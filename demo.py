"""
demo.py: Este archivo es la mini cripto "funcionando", la llamamos cryptodemo, me la tratan con cariño :).

Aqui NO hay nada de lo siguiente:
- NO hay reglas de validación (eso está en blockchain.py)
- NO hay criptografia (eso esta en crypto.py)
- NO hay ninguna definicion que competa al modelado de los datos (eso esta en models.py).

Este archivo únicamente conecta todas esas piezas para mostrar el flujo que logramos hacer.

¿Cómo ejecutarlo?
    1. Crear y activar un entorno virtual.
    2. Instalar las dependencias: pip install -r requirements.txt
    3. Correr la demo:             python demo.py

Tambien pueden usar uv pero ahi no me meto yo

El flujo que se mostrara a continuacion sera el siguiente:
  1. Se crea la blockchain: el libro contable compartido donde quedan registradas todas las transacciones(si alguien lo modifica, se detecta)
  2. Se crean tres billeteras (David, Santiago y Mina): cada billetera no es mas que un par de llaves, una pública (el "número de cuenta" para recibir) y una privada (la "clave secreta" para autorizar pagos).
  3. Mina mina un bloque y gana monedas: como minero, agrupa transacciones en un bloque, realiza la Prueba de Trabajo para sellar el bloque y recibe monedas nuevas como recompensa(es basicamente un chulo).
  4. Mina le envía monedas a David, y David a Santiago: se crean transacciones firmadas digitalmente que luego se confirman en un nuevo bloque.
  5. Cuatro trampas que la red rechaza una vez mas cortesia de la IA: intentos de fraude (como gastar monedas que no tenemos (ash..) o falsificar firmas) que el sistema detecta y bloquea.
  6. Prueba de Merkle: una verificación matemática rápida para demostrar que una transacción pertenece a un bloque sin tener que revisar el bloque entero.
  7. La cadena completa: se imprime todo el historial de bloques creados de principio a fin.
"""

import time

from blockchain import CadenaDeBloques, ErrorCadena, validar_cadena
from config import UNIDADES_POR_MONEDA
from crypto import generar_claves, prueba_merkle, firmar, verificar_prueba_merkle
from models import Bloque, Transaccion

PAUSAR = True  # Es una flag que cambia el modo. True: espera un Enter entre pasos (para presentar). False: corre todo seguido.


# ---------------------------------------------------------------------------
# Funciones de ayuda para mostrar cosas en pantalla
# ---------------------------------------------------------------------------


def pausa():
    if PAUSAR:
        input("\n   [Enter para continuar]")


def titulo(texto):
    print("\n" + "=" * 70)
    print(" " + texto)
    print("=" * 70)


def corto(texto):
    """Las claves y los hashes son muy largos: mostramos solo el principio."""
    return texto[:12] + "..."


def pyc(unidades):
    """Convierte unidades enteras a formato PYC únicamente para mostrarlas en pantalla.

    ACLARACIÓN:
        En la blockchain nunca guardamos dinero con `float` porque los decimales en binario
        tienen errores de redondeo (por ejemplo, en Python `0.1 + 0.2` da `0.30000000000000004`).
        Por eso internamente todo se guarda en unidades enteras (1 PYC = 100.000.000 unidades)
        y solo dividimos aquí por comodida, una vez mas detalle implementado cortesia de la IA.
    """
    return f"{unidades / UNIDADES_POR_MONEDA:.8f} PYC"


def mostrar_bloque(bloque):
    print(f"   Bloque #{bloque.indice}")
    print(f"     hash:          {bloque.hash}")
    print(f"     hash anterior: {bloque.hash_anterior}")
    print(f"     nonce:         {bloque.nonce}")
    print(f"     transacciones: {len(bloque.transacciones)}")
    for tx in bloque.transacciones:
        de = (
            "COINBASE (monedas nuevas)" if tx.es_coinbase() else nombre_de(tx.remitente)
        )
        print(
            f"       - {de} -> {nombre_de(tx.destinatario)}: {pyc(tx.monto)} (comisión {tx.comision})"
        )


def mostrar_saldos():
    for billetera in billeteras:
        print(
            f"   {billetera['nombre']:8} tiene {pyc(nodo.saldo(billetera['publica']))}"
        )


# ---------------------------------------------------------------------------
# Billeteras y transacciones
# En la blockchain no existen "nombres de usuario": una cuenta es simplemente
# su clave pública. Aquí usamos un diccionario con un nombre solo para que la
# salida en la terminal sea mas bonita :)
# ---------------------------------------------------------------------------


def crear_billetera(nombre):
    """Crea una billetera generando un par de claves criptográficas utilizando Ed25519.

    - clave pública: es como un Nequi o un número de cuenta, se la puede pasar a alguien para que le consignen a uno; compartirla no es peligroso
    - clave privada: es secreta y sirve para firmar transacciones que gasten monedas de esta cuenta. Siguiendo con las metaforas es la clave del cajero y la firma en el cheque (si da papaya, lo dejan en ceros).
    """
    privada, publica = generar_claves()
    return {"nombre": nombre, "privada": privada, "publica": publica}


def nombre_de(clave_publica):
    """Traduce una clave pública al nombre legible de la demo (solo para imprimir)."""
    for billetera in billeteras:
        if billetera["publica"] == clave_publica:
            return billetera["nombre"]
    return corto(clave_publica)


def crear_transaccion(remitente, destinatario, monedas, comision=1):
    """Crea y firma una transacción en tres pasos. Solo quien tiene la clave privada puede firmarla.

    ACLARACIONES:
        - `**datos` desempaqueta el diccionario y pasa cada par clave-valor como argumento
          con nombre a `Transaccion(...)`.
        - Creamos una instancia de la clase `Transaccion` dos veces (primero sin firma y luego con `firma=firma`)
          porque en models.py activamos `frozen=True`: una vez creada, no podemos modificarle
          el campo `firma` después asi que paila
    """
    datos = {
        "remitente": remitente["publica"],
        "destinatario": destinatario["publica"],
        "monto": monedas * UNIDADES_POR_MONEDA,  # pasamos de PYC a unidades enteras
        "comision": comision,
        "nonce": nodo.siguiente_nonce(remitente["publica"]),
        "timestamp": time.time(),
    }
    que_firmar = Transaccion(
        **datos
    ).hash_a_firmar()  # 1. hash que resume la tx (sin firma + ID_RED)
    firma = firmar(
        remitente["privada"], que_firmar
    )  # 2. firma digital Ed25519 con la clave privada
    return Transaccion(**datos, firma=firma)  # 3. transacción definitiva ya firmada


def enviar(remitente, destinatario, monedas):
    """Construye la tx firmada y la envía a la mempool del nodo (aún no está en un bloque).
    Al blockchain las transacciones entran en bloques cuando un minero pasa la prueba de trabajo mientras tanto se quedan en el mempool"""
    tx = crear_transaccion(remitente, destinatario, monedas)
    nodo.agregar_transaccion(tx)
    print(
        f"   {remitente['nombre']} envía {monedas} PYC a {destinatario['nombre']}: aceptada en la mempool"
    )


def minar(minero):
    """Ejecuta la prueba de trabajo hasta encontrar un bloque válido y lo agrega a la cadena.

    Nota: el número de intentos y el tiempo cambian en cada ejecución(no es determinista) porque encontrar un hash
    que empiece con la dificultad exigida (`0000`) es esencialmente un proceso de ensayo y error.
    """
    print(
        f"   {minero['nombre']} está minando (buscando un hash que empiece con 0000)..."
    )
    inicio = time.time()
    bloque = nodo.minar(minero["publica"])
    # Sumamos 1 porque el minero empieza probando desde nonce = 0
    print(
        f"   ¡Encontrado! Probó {bloque.nonce + 1} nonces en {time.time() - inicio:.2f} segundos\n"
    )
    mostrar_bloque(bloque)
    return bloque


# ---------------------------------------------------------------------------
# El flujo
# ---------------------------------------------------------------------------

titulo("1. Se crea la blockchain")
nodo = CadenaDeBloques(ruta=None)  # ruta=None: vive en memoria, no se guarda en disco
print("   Toda blockchain empieza con un bloque fijo, el bloque génesis:\n")
mostrar_bloque(nodo.cadena[0])
pausa()

titulo("2. Se crean tres billeteras")
# Generamos los pares de claves pública y privada independientes para cada participante.
david = crear_billetera("David")
santiago = crear_billetera("Santiago")
mina = crear_billetera("Mina")
billeteras = [david, santiago, mina]
for billetera in billeteras:
    print(
        f"   {billetera['nombre']:8} clave pública: {corto(billetera['publica'])}   "
        f"(la privada la guarda solo ella/él)"
    )
pausa()

titulo("3. Mina mina un bloque y gana la recompensa")
# Prueba de Trabajo (PoW): sella el bloque pendiente y emite la recompensa (coinbase) a favor de Mina que se la pasa ruyendo hueso
minar(mina)
print()
mostrar_saldos()
pausa()

titulo("4. Mina le envía 20 PYC a David, y David le envía 5 PYC a Santiago")
enviar(mina, david, 20)
# Aquí pasa algo interesante: David todavía no tiene las 20 PYC confirmadas en un bloque,
# pero el nodo lleva un estado pendiente (cadena + mempool), así que ya cuenta esa tx
# y le permite gastar parte de ese saldo dentro del mismo bloque futuro
enviar(david, santiago, 5)
print(
    "\n   Las transacciones esperan en la mempool hasta que alguien mine un bloque:\n"
)
minar(mina)
print()
mostrar_saldos()
print("\n   (Mina ganó otros 50 PYC más las comisiones de las dos transacciones)")
pausa()

# Aquí ponemos a prueba la seguridad de la red con 4 intentos pa tumbarla.
# Usamos `try / except ErrorCadena` para atajar el rechazo del nodo y ver por qué los rebota
# sin que se nos reviente el script (una vez más, gracias a la IA).
titulo("5. Cuatro trampas que la red rechaza")

# Hay cosas que no se pueden hacer, llamemoslas reglas, por ejemplo uno no puede secuestrar un exito y salir ileso, quien lo diria... >:c
# Regla 1: No se puede gastar lo que no se tiene (hay que verificar el saldo por eso)
print("\n   Trampa 1: David intenta enviar 1000 PYC (no los tiene)")
try:
    enviar(david, santiago, 1000)
except ErrorCadena as error:
    print(f"   RECHAZADA: {error}")

# Regla 2: Suplantación de identidad (hay que verificar la firma Ed25519)
print(
    "\n   Trampa 2: Santiago crea una transacción 'de David para Santiago' y la firma con SU clave"
)
datos = {
    "remitente": david["publica"],  # dice venir de David...
    "destinatario": santiago["publica"],
    "monto": 10 * UNIDADES_POR_MONEDA,
    "comision": 1,
    "nonce": nodo.siguiente_nonce(david["publica"]),
    "timestamp": time.time(),
}
firma_de_santiago = firmar(
    santiago["privada"], Transaccion(**datos).hash_a_firmar()
)  # ...pero la firma con la clave privada de Santiago (no coincide con la pública de David)
falsa = Transaccion(**datos, firma=firma_de_santiago)
try:
    nodo.agregar_transaccion(falsa)
except ErrorCadena as error:
    print(f"   RECHAZADA: {error}")

# Regla 3: Ataque de repetición / Replay attack (control por nonce secuencial)
print(
    "\n   Trampa 3: Santiago reenvía una transacción vieja de David para cobrar dos veces"
)
vieja = nodo.cadena[2].transacciones[
    2
]  # la tx del paso 4 ya fue cobrada (nonce 0 gastado)
try:
    nodo.agregar_transaccion(vieja)
except ErrorCadena as error:
    print(f"   RECHAZADA: {error}")

# Regla 4: Inmutabilidad del historial (Árbol de Merkle y hash del bloque).
# Como los campos de un `Bloque` son inmutables gracias a Pydantic (`frozen=True`), simulamos a un hacker que altera un bloque ya minado
# (en memoria, sobre una copia de la cadena): pasamos el bloque a diccionario, alteramos el monto y lo volvemos a armar.(una vez mas cortesia de la ia, es mala cuando se lo propone)
print("\n   Trampa 4: alguien edita un bloque ya minado y cambia 5 PYC por 500 PYC")
copia = nodo.cadena.copy()
datos = copia[2].model_dump()
datos["transacciones"][2]["monto"] = 500 * UNIDADES_POR_MONEDA
copia[2] = Bloque.model_validate(datos)
try:
    validar_cadena(copia)
except ErrorCadena as error:
    print(f"   RECHAZADA: {error}")
    print("   (cambiar una sola transacción cambia el raiz_tx, y eso rompe el bloque)")
pausa()

# Prueba de Merkle (SPV): permite comprobar que una tx está metida en un bloque sin tener que
# bajar toda la historia. `prueba` trae las tuplas `(lado, hash_hermano)` para ir subiendo
# por el árbol hasta reconstruir `bloque.raiz_tx` y verificar que coincida.
titulo("6. Prueba de Merkle: ¿está esta transacción en el bloque?")
enviar(santiago, david, 1)
enviar(david, mina, 2)
enviar(mina, santiago, 3)
print()
bloque = minar(mina)
ids_tx = [tx.id_tx() for tx in bloque.transacciones]
prueba = prueba_merkle(ids_tx, 2)
print(
    f"\n   El bloque tiene {len(ids_tx)} transacciones. Para demostrar que la #2 está dentro"
)
print(f"   no hace falta descargarlas todas: basta su id_tx y {len(prueba)} hashes:")
for lado, hash_hermano in prueba:
    print(f"     {lado:9} {corto(hash_hermano)}")
print(
    f"   ¿La prueba coincide con el raiz_tx del bloque? {verificar_prueba_merkle(ids_tx[2], prueba, bloque.raiz_tx)}"
)
# Metemos un hash falso (64 ceros) para demostrar que si alteran un solo dato en el camino,
# la raíz recalculada no da ni por cerca y la verificación devuelve False.
print(
    f"   ¿Y si alguien cambia un hash de la prueba?     "
    f"{verificar_prueba_merkle(ids_tx[2], [(prueba[0][0], '00' * 32)] + prueba[1:], bloque.raiz_tx)}"
)
pausa()

titulo("7. La cadena completa")
for bloque in nodo.cadena:
    print(
        f"   #{bloque.indice}  hash {corto(bloque.hash)}  anterior {corto(bloque.hash_anterior)}  "
        f"{len(bloque.transacciones)} tx"
    )
print(
    "\n   Cada bloque guarda el hash del anterior: cambiar uno rompe todos los que vienen después."
)
print(f"   ¿La cadena completa es válida? ", end="")
validar_cadena(nodo.cadena)
print("Sí\n")
mostrar_saldos()
