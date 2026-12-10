"""
blockchain.py: Este es el corazón de nuestra mini cripto, aquí viven los componentes básicos
de toda cripto: reglas de validación, la mempool y el minado.

Aquí NO hay nada de lo siguiente:
- NO hay nada de Transacciones ni Bloques (eso está en models.py).
- NO se implementa SHA-256, Merkle ni Ed25519 (eso está en crypto.py).
- NO imprime nada en terminal (eso está en demo.py).

Cómo leer este archivo. Hay 2 cosas aquí:
  1. Funciones de reglas (`aplicar_transaccion`, `revisar_bloque`, `calcular_estado`, `validar_cadena`):
     Que son funciones que no dependen del nodo: reciben los datos y los verifican paso a paso.
  2. La clase `CadenaDeBloques` (el nodo): guarda la cadena y la mempool y coordina el minado.
     De ahí su nombre: es lo que en nuestro caso funciona como "Blockchain".
"""

from config import COINBASE, DIFICULTAD, MAX_TX_POR_BLOQUE, RECOMPENSA
from models import Bloque, Transaccion, calcular_raiz_tx

# Prefijo que debe cumplir el hash de todo bloque minado (por ejemplo, con DIFICULTAD = 4 es "0000").
# Es básicamente una cadena que se forma con una cantidad dada de ceros que va al inicio del hash del bloque.
# La lógica es simple: como SHA-256 produce una salida impredecible gracias a algo llamado efecto avalancha,
# la única forma de conseguir un hash que empiece por "0000" es probar miles o millones de valores de nonce
# por pura fuerza bruta hasta pegarle a uno que cumpla. Ni siquiera quien mina puede adivinar el resultado
# de antemano, así que no le queda otra que quemar CPU (por eso mismo se llama "prueba de trabajo").
OBJETIVO = "0" * DIFICULTAD


# ---------------------------------------------------------------------------
# 1. Reglas de validación
# ---------------------------------------------------------------------------


def crear_genesis() -> Bloque:
    """Construye el bloque #0, el primero y de forma determinista.

    ACLARACIONES:
        - No contiene transacciones (`transacciones=[]`); en su lugar usa `hash_anterior` en 64 ceros
          para que todo nodo obtenga el mismo hash.
        - Está exento de cumplir `OBJETIVO`, ya que actúa como el bloque inicial acordado de la red.
    """
    genesis = Bloque(0, [], "0" * 64, calcular_raiz_tx([]))
    genesis.hash = genesis.calcular_hash()
    return genesis


def aplicar_transaccion(saldos: dict[str, int], nonces: dict[str, int], tx: Transaccion) -> None:
    """Aquí revisamos una transacción normal contra `saldos` y `nonces`, y solo si pasa TODO el checklist la aplicamos.

    ACLARACIONES:
        - Es "todo o nada": si falla una sola regla se lanza `Exception` y los diccionarios quedan intactos,
          como si la tx nunca hubiera llegado.
        - Al que envía se le descuenta `monto + comision`, pero al que recibe solo se le suma `monto`.
          ¿Y la comisión? Nadie la recibe aquí: el minero se la cobra toda junta en la coinbase del bloque.
    """
    if tx.es_coinbase():
        raise Exception("la coinbase solo puede ser la primera transacción de un bloque")
    # 1. Montos (ni cero ni negativo)
    if not (tx.monto > 0 and tx.comision >= 0):
        raise Exception("el monto debe ser mayor que 0 y la comisión no puede ser negativa")
    # 2. No enviarse a uno mismo
    if tx.remitente == tx.destinatario:
        raise Exception("remitente y destinatario son iguales")
    # 3. Nonce: tiene que ser exactamente el que sigue para esa cuenta (así se evita repetir una tx vieja)
    nonce_esperado = nonces.get(tx.remitente, 0)
    if tx.nonce != nonce_esperado:
        raise Exception(f"nonce {tx.nonce} inválido, se esperaba {nonce_esperado}")
    # 4. Saldo: le tiene que alcanzar para el envío MÁS la comisión
    saldo = saldos.get(tx.remitente, 0)
    if saldo < tx.monto + tx.comision:
        raise Exception(f"saldo insuficiente: tiene {saldo}, necesita {tx.monto + tx.comision}")
    # 5. Firma Ed25519. Va de últimas a propósito: es la comprobación más lenta de todas,
    #    así que una tx con el nonce o el saldo mal se rebota rápido sin gastar CPU verificando firmas.
    if not tx.tiene_firma_valida():
        raise Exception("firma inválida")

    saldos[tx.remitente] = saldo - tx.monto - tx.comision
    saldos[tx.destinatario] = saldos.get(tx.destinatario, 0) + tx.monto
    nonces[tx.remitente] = nonce_esperado + 1


def revisar_bloque(bloque: Bloque, anterior: Bloque) -> None:
    """Revisa que `bloque` esté bien encadenado a `anterior` y que su prueba de trabajo sea correcta."""
    # 1 y 2. Encadenamiento con el bloque anterior
    if bloque.indice != anterior.indice + 1:
        raise Exception(f"índice {bloque.indice}, se esperaba {anterior.indice + 1}")
    if bloque.hash_anterior != anterior.hash:
        raise Exception("hash_anterior no coincide con el bloque anterior")
    # 3. Raíz de Merkle (`raiz_tx`): tiene que coincidir con la que salga de las tx del bloque
    if bloque.raiz_tx != calcular_raiz_tx(bloque.transacciones):
        raise Exception("raiz_tx no coincide con las transacciones")
    # 4. El hash tiene que coincidir con lo que da recalcularlo, y además cumplir la dificultad (prueba de trabajo)
    if bloque.hash != bloque.calcular_hash():
        raise Exception("el hash no coincide con la cabecera")
    if not bloque.hash.startswith(OBJETIVO):
        raise Exception("el hash no cumple la dificultad")


def calcular_estado(bloques: list[Bloque], pendientes: list[Transaccion]) -> tuple[dict[str, int], dict[str, int]]:
    """Revisa una cadena completa, del génesis hasta el último bloque, y retorna los saldos y nonces que deja.

    Para explicarlo mejor: la crypto usa el modelo de cuentas (como Ethereum), no el de monedas
    sin gastar o UTXO (como Bitcoin). Este estado nunca se edita manualmente; siempre se deriva ejecutando
    los bloques secuencialmente desde el bloque génesis, porque lógicamente el estado corresponde al
    registro de transacciones.

    De paso confirma que el primer bloque sea exactamente el génesis de `crear_genesis()`: si alguien
    arranca la cadena con otro bloque "inicial", la historia completa se rechaza desde la primera fila.

    `pendientes` son las tx de la mempool: se aplican al final, encima de lo que ya está confirmado.
    """
    if len(bloques) == 0 or bloques[0].hash != crear_genesis().hash:
        raise Exception("el bloque génesis no coincide")
    saldos = {}
    nonces = {}
    for i in range(1, len(bloques)):
        bloque = bloques[i]
        revisar_bloque(bloque, bloques[i - 1])
        # 5. Una sola coinbase y va de primera
        if len(bloque.transacciones) == 0 or not bloque.transacciones[0].es_coinbase():
            raise Exception("la primera transacción debe ser la coinbase")
        coinbase = bloque.transacciones[0]
        # 6. Todas las demás transacciones, en orden
        comisiones = 0
        for tx in bloque.transacciones[1:]:
            aplicar_transaccion(saldos, nonces, tx)  # también rechaza si alguien metió una segunda coinbase
            comisiones += tx.comision
        # 5 (cont.). La coinbase no puede "imprimirse" plata de más: tiene que ser exactamente recompensa + comisiones
        if coinbase.monto != RECOMPENSA + comisiones:
            raise Exception(f"la coinbase debe ser {RECOMPENSA + comisiones}")
        # Se acredita al final: el minero no puede gastar en este mismo bloque lo que acaba de ganar en él
        saldos[coinbase.destinatario] = saldos.get(coinbase.destinatario, 0) + coinbase.monto
    for tx in pendientes:
        aplicar_transaccion(saldos, nonces, tx)
    return saldos, nonces


def validar_cadena(bloques: list[Bloque]) -> tuple[dict[str, int], dict[str, int]]:
    """Revisa una cadena completa sin contar ninguna tx pendiente."""
    return calcular_estado(bloques, [])


# ---------------------------------------------------------------------------
# 2. El nodo (CadenaDeBloques)
# Esta es la parte que sí tiene memoria: guarda la cadena y la mempool,
# y usa las reglas de arriba para decidir qué entra y qué no.
# ---------------------------------------------------------------------------


class CadenaDeBloques:
    """Esta clase es la que hace de "blockchain" en nuestro caso: aquí están la cadena y la mempool."""

    def __init__(self):
        self.cadena = [crear_genesis()]
        self.mempool = []  # tx válidas esperando a ser minadas

    # --- Consultas ---

    def saldo(self, direccion: str) -> int:
        """Retorna el saldo de `direccion` en unidades enteras. Mira solo lo confirmado en la cadena."""
        saldos, nonces = validar_cadena(self.cadena)
        return saldos.get(direccion, 0)

    def siguiente_nonce(self, direccion: str) -> int:
        """Retorna el próximo nonce que le toca usar a `direccion`.

        Ojo: también se cuentan las tx de la mempool, así que una tx que aún está en la mempool ya "ocupa" su nonce
        y la siguiente no puede repetirlo.
        """
        saldos, nonces = calcular_estado(self.cadena, self.mempool)
        return nonces.get(direccion, 0)

    # --- Transacciones ---

    def agregar_transaccion(self, tx: Transaccion) -> None:
        """Revisa `tx` contra las reglas y, si pasa, la deja esperando en la mempool.

        Aquí es donde entra una transacción nueva al nodo (por ejemplo, cada `enviar(...)` de demo.py
        termina acá). Se valida contra cadena + mempool, no solo contra la cadena.
        Con esto evitamos el doble gasto dentro de la mempool: si David ya gastó 5 PYC en una tx que
        aún no se mina, no puede volver a gastarlos en otra tx. Además le permite a una cuenta mandar
        varias tx seguidas (nonce 0, 1, 2...) sin tener que esperar a que minen cada una.
        """
        calcular_estado(self.cadena, self.mempool + [tx])
        self.mempool.append(tx)

    # --- Bloques ---

    def minar(self, direccion_minero: str) -> Bloque:
        """Arma el bloque candidato, resuelve la prueba de trabajo y lo mete en la cadena.

        Al terminar se vuelve a revisar la cadena entera con el bloque nuevo:
        no le vamos a creer ni a lo que acabamos de construir nosotros mismos.
        """
        anterior = self.cadena[-1]
        txs = self.mempool[:MAX_TX_POR_BLOQUE]
        indice = anterior.indice + 1
        comisiones = 0
        for tx in txs:
            comisiones += tx.comision
        # El nonce de la coinbase es el índice del bloque. Así dos coinbases nunca son
        # idénticas (sin esto, mismo minero y mismo monto en dos bloques darían el mismo `id_tx`).
        coinbase = Transaccion(COINBASE, direccion_minero, RECOMPENSA + comisiones, 0, indice)
        transacciones = [coinbase] + txs
        bloque = Bloque(indice, transacciones, anterior.hash, calcular_raiz_tx(transacciones))

        # Prueba de trabajo
        bloque.hash = bloque.calcular_hash()
        while not bloque.hash.startswith(OBJETIVO):
            bloque.nonce += 1
            bloque.hash = bloque.calcular_hash()

        validar_cadena(self.cadena + [bloque])
        self.cadena.append(bloque)
        self.mempool = self.mempool[MAX_TX_POR_BLOQUE:]
        return bloque
