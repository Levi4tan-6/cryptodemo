"""
blockchain.py: Este es el corazón de nuestra mini cripto, aquí viven los componentes básicos
de toda cripto: reglas de validación, la mempool, el minado, el consenso y el guardado en disco.

Aquí NO hay nada de lo siguiente:
- NO hay nada de Transacciones ni Bloques (eso está en models.py).
- NO se implementa SHA-256, Merkle ni Ed25519 (eso está en crypto.py).
- NO imprime nada en terminal (eso está en demo.py).

Cómo leer este archivo. Hay 2 cosas aquí:
  1. Funciones de reglas (`aplicar_transaccion`, `validar_bloque`, `validar_cadena`, `llenar`):
     Que son funciones que no dependen del nodo: reciben un estado y lo verifican paso a paso sin tocar disco ni hilos.
  2. La clase `CadenaDeBloques` (el nodo): guarda la cadena, el estado confirmado, la mempool
     y el estado pendiente, coordina el minado y persiste los datos en disco. De ahí su nombre:
     es lo que en nuestro caso funciona como "Blockchain".

Los comentarios marcados con "Extra:" señalan reglas que no estaban en la especificación y que
cerramos por nuestra cuenta para tapar huecos de seguridad concretos.
"""

import json
import os
import threading
import time

from config import (
    COINBASE,
    ARCHIVO_DATOS,
    DIFICULTAD,
    TIMESTAMP_GENESIS,
    INTERVALO_HALVING,
    RECOMPENSA_INICIAL,
    MONTO_MAXIMO,
    MAX_ADELANTO,
    MAX_MEMPOOL,
    MAX_TX_POR_BLOQUE,
    COMISION_MINIMA,
)
from crypto import es_hex
from models import (
    Bloque,
    Transaccion,
    calcular_raiz_tx,
    hash_cabecera,
    prefijo_cabecera,
)

# Prefijo que debe cumplir el hash de todo bloque minado (por ejemplo, con DIFICULTAD = 4 es "0000").
# Es básicamente una cadena que se forma con una cantidad dada de ceros que va al inicio del hash del bloque.
# La lógica es simple: como SHA-256 produce una salida impredecible gracias a algo llamado efecto avalancha,
# la única forma de conseguir un hash que empiece por "0000" es probar miles o millones de valores de nonce
# por pura fuerza bruta hasta pegarle a uno que cumpla. Ni siquiera quien mina puede adivinar el resultado
# de antemano, así que no le queda otra que quemar CPU (por eso mismo se llama "prueba de trabajo").
OBJETIVO = "0" * DIFICULTAD


class ErrorCadena(Exception):
    """Excepción propia para rechazar transacciones o bloques que rompen alguna regla.

    Por qué usar una excepción propia?
    Permite que la capa de presentación (`demo.py`) capture únicamente errores de validación
    mediante `except ErrorCadena`, evitando ocultar fallos reales de programación o de sistema.
    Sin esto, un `except Exception` se tragaría también nuestros propios bugs y nos quedaríamos
    con una demo que "funciona" pero escondiendo errores de verdad.
    """


class Estado:
    """El libro donde llevamos las cuentas. Llamémoslo el "estado": el blockchain va a tender a cambiar, no?
    Aquí guardamos el saldo y el próximo nonce esperado de cada dirección.

    Para explicarlo mejor: la crypto usa el modelo de cuentas (como Ethereum), no el de monedas
    sin gastar o UTXO (como Bitcoin). Este estado nunca se edita manualmente; siempre se deriva ejecutando
    los bloques secuencialmente desde el bloque génesis, porque lógicamente el estado corresponde al
    registro de transacciones.
    """

    def __init__(self, saldos=None, nonces=None):
        self.saldos: dict[str, int] = dict(saldos or {})
        self.nonces: dict[str, int] = dict(nonces or {})

    def copiar(self) -> "Estado":
        """Retorna una copia para probar cambios sin arriesgar el estado real.

        ¿Y para qué copiar? Porque cuando revisamos un bloque lo aplicamos "en borrador": si resulta
        que una tx del final está mal, tiramos la copia y el original ni se enteró.
        Ojo con cómo se crea la copia: `Estado(...)` arma sus PROPIOS diccionarios con `dict(...)`,
        por eso lo que le hagamos a `copia.saldos` no se le refleja al original.
        """
        return Estado(self.saldos, self.nonces)


# ---------------------------------------------------------------------------
# 1. Reglas de validación
# ---------------------------------------------------------------------------


def recompensa_bloque(indice: int) -> int:
    """Calcula cuántas monedas nuevas recibe el minero por el bloque `indice`.

    ¿Y eso del "halving"? Pues que cada `INTERVALO_HALVING` bloques (1.000 según config.py) la
    recompensa se parte a la mitad, igual que hace Bitcoin. Se usa división entera (`//`) porque
    nunca podemos tener monedas "con decimales" por debajo de la unidad mínima.
    (este mecanismo se pensó con ayuda de la IA)
    """
    return RECOMPENSA_INICIAL // 2 ** (indice // INTERVALO_HALVING)  # halving


def crear_genesis() -> Bloque:
    """Construye el bloque #0, el primero y de forma determinista.

    ACLARACIONES:
        - No contiene transacciones (`transacciones=[]`); en su lugar usa `hash_anterior` en 64 ceros y
          una marca de tiempo fija (`TIMESTAMP_GENESIS`) para que todo nodo obtenga el mismo hash.
        - Está exento de cumplir `OBJETIVO`, ya que actúa como el bloque inicial acordado de la red.
    """
    raiz_tx = calcular_raiz_tx([])
    hash_bloque = hash_cabecera(
        prefijo_cabecera(0, TIMESTAMP_GENESIS, "0" * 64, raiz_tx), 0
    )
    return Bloque(
        indice=0,
        timestamp=TIMESTAMP_GENESIS,
        transacciones=[],
        hash_anterior="0" * 64,
        raiz_tx=raiz_tx,
        nonce=0,
        hash=hash_bloque,
    )


def aplicar_transaccion(estado: Estado, tx: Transaccion) -> None:
    """Aquí revisamos una transacción normal contra `estado`, y solo si pasa TODO el checklist la aplicamos.

    ACLARACIONES:
        - Es "todo o nada": si falla una sola regla se lanza `ErrorCadena` y `estado` queda intacto,
          como si la tx nunca hubiera llegado.
        - Al que envía se le descuenta `monto + comision`, pero al que recibe solo se le suma `monto`.
          ¿Y la comisión? Nadie la recibe aquí: el minero se la cobra toda junta en la coinbase del bloque.
    """
    if tx.es_coinbase():
        raise ErrorCadena(
            "la coinbase solo puede ser la primera transacción de un bloque"
        )
    if not (
        es_hex(tx.remitente, 64)
        and es_hex(tx.destinatario, 64)
        and es_hex(tx.firma, 128)
    ):
        raise ErrorCadena("remitente, destinatario o firma mal formados")
    # 1. Montos (ni cero ni negativo, ni por encima de MONTO_MAXIMO; y la comisión al menos la mínima)
    if not (
        0 < tx.monto <= MONTO_MAXIMO and COMISION_MINIMA <= tx.comision <= MONTO_MAXIMO
    ):
        raise ErrorCadena(
            f"el monto debe estar entre 1 y {MONTO_MAXIMO}, y la comisión ser >= {COMISION_MINIMA}"
        )
    # 2. No enviarse a uno mismo
    if tx.remitente == tx.destinatario:
        raise ErrorCadena("remitente y destinatario son iguales")
    # 4. Nonce: tiene que ser exactamente el que sigue para esa cuenta (así se evita repetir una tx vieja)
    nonce_esperado = estado.nonces.get(tx.remitente, 0)
    if tx.nonce != nonce_esperado:
        raise ErrorCadena(f"nonce {tx.nonce} inválido, se esperaba {nonce_esperado}")
    # 5. Saldo: le tiene que alcanzar para el envío MÁS la comisión
    saldo = estado.saldos.get(tx.remitente, 0)
    if saldo < tx.monto + tx.comision:
        raise ErrorCadena(
            f"saldo insuficiente: tiene {saldo}, necesita {tx.monto + tx.comision}"
        )
    # 3. Firma Ed25519. Va de últimas a propósito: es la comprobación más lenta de todas,
    #    así que una tx con el nonce o el saldo mal se rebota rápido sin gastar CPU verificando firmas.
    if not tx.tiene_firma_valida():
        raise ErrorCadena("firma inválida")

    estado.saldos[tx.remitente] = saldo - tx.monto - tx.comision
    estado.saldos[tx.destinatario] = estado.saldos.get(tx.destinatario, 0) + tx.monto
    estado.nonces[tx.remitente] = nonce_esperado + 1


def validar_bloque(bloque: Bloque, anterior: Bloque, estado: Estado) -> Estado:
    """Revisa un bloque minado contra todas las reglas y, si pasa, retorna el `Estado` que deja.

    ACLARACIÓN:
        Ojo, el `estado` que recibe nunca se toca: todo se aplica sobre una copia (`nuevo_estado`).
        Así, si la última tx del bloque resulta inválida, no queda nada aplicado a medias.
        Un bloque o entra entero y bueno, o no entra.
    """
    # 1 y 2. Encadenamiento con el bloque anterior
    if bloque.indice != anterior.indice + 1:
        raise ErrorCadena(f"índice {bloque.indice}, se esperaba {anterior.indice + 1}")
    if bloque.hash_anterior != anterior.hash:
        raise ErrorCadena("hash_anterior no coincide con el bloque anterior")
    # Extra: el tiempo no puede retroceder respecto al bloque previo ni adelantarse demasiado a nuestro reloj
    if not anterior.timestamp <= bloque.timestamp <= time.time() + MAX_ADELANTO:
        raise ErrorCadena(
            "timestamp anterior al bloque previo o demasiado en el futuro"
        )
    # 3. Raíz de Merkle (`raiz_tx`): tiene que coincidir con la que salga de las tx del bloque
    if bloque.raiz_tx != calcular_raiz_tx(bloque.transacciones):
        raise ErrorCadena("raiz_tx no coincide con las transacciones")
    # 4. El hash tiene que coincidir con lo que da recalcularlo, y además cumplir la dificultad (prueba de trabajo)
    if bloque.hash != bloque.calcular_hash():
        raise ErrorCadena("el hash no coincide con la cabecera")
    if not bloque.hash.startswith(OBJETIVO):
        raise ErrorCadena("el hash no cumple la dificultad")
    # 5. Una sola coinbase y va de primera. Ojo con el +1: es que la coinbase no cuenta en el tope de tx
    if len(bloque.transacciones) > MAX_TX_POR_BLOQUE + 1:
        raise ErrorCadena("demasiadas transacciones")
    if not bloque.transacciones or not bloque.transacciones[0].es_coinbase():
        raise ErrorCadena("la primera transacción debe ser la coinbase")
    coinbase = bloque.transacciones[0]
    if (
        coinbase.comision != 0
        or coinbase.firma != ""
        or not es_hex(coinbase.destinatario, 64)
    ):
        raise ErrorCadena("coinbase mal formada")
    # Extra: el nonce de la coinbase debe ser el índice del bloque. Así dos coinbases nunca son
    # idénticas (sin esto, mismo minero y mismo monto en dos bloques darían el mismo `id_tx`).
    if coinbase.nonce != bloque.indice:
        raise ErrorCadena("el nonce de la coinbase debe ser el indice del bloque")
    # 6. Todas las demás transacciones, en orden, aplicadas sobre una copia del estado
    nuevo_estado = estado.copiar()
    comisiones = 0
    for tx in bloque.transacciones[1:]:
        aplicar_transaccion(
            nuevo_estado, tx
        )  # también rechaza si alguien metió una segunda coinbase
        comisiones += tx.comision
    # 5 (cont.). La coinbase no puede "imprimirse" plata de más: tiene que ser exactamente recompensa + comisiones
    if coinbase.monto != recompensa_bloque(bloque.indice) + comisiones:
        raise ErrorCadena(
            f"la coinbase debe ser {recompensa_bloque(bloque.indice) + comisiones}"
        )
    # Se acredita al final: el minero no puede gastar en este mismo bloque lo que acaba de ganar en él
    nuevo_estado.saldos[coinbase.destinatario] = (
        nuevo_estado.saldos.get(coinbase.destinatario, 0) + coinbase.monto
    )
    return nuevo_estado


def validar_cadena(bloques: list[Bloque]) -> Estado:
    """Revisa una cadena completa, del génesis hasta el último bloque, y retorna el estado final.

    De paso confirma que el primer bloque sea exactamente el génesis de `crear_genesis()`: si alguien
    arranca la cadena con otro bloque "inicial", la historia completa se rechaza desde la primera fila.
    """
    if not bloques or bloques[0].model_dump() != crear_genesis().model_dump():
        raise ErrorCadena("el bloque génesis no coincide")
    estado = Estado()
    for i in range(1, len(bloques)):
        estado = validar_bloque(bloques[i], bloques[i - 1], estado)
    return estado


def llenar(
    estado: Estado, candidatas: list[Transaccion], limite: int
) -> list[Transaccion]:
    """De una lista de tx candidatas, va metiendo en `estado` todas las que pueda hasta llegar a `limite`.

    Para explicarlo mejor: cuando el minero ordena las candidatas por comisión (las que pagan más primero),
    puede quedar la tx de nonce 6 antes que la de nonce 5 de la misma cuenta. En la primera vuelta la de
    nonce 6 se rebota, pero la de nonce 5 sí entra; en la segunda vuelta la de nonce 6 ya es válida y entra.
    Por eso se dan varias vueltas: una tx puede volverse válida gracias a otra que entró antes.
    El bucle se para cuando llena el cupo o cuando da una vuelta completa sin poder meter ninguna más
    (si en una vuelta no entró ninguna, en la siguiente tampoco va a entrar).
    """
    aceptadas = []
    restantes = list(candidatas)
    while len(aceptadas) < limite:
        reintentar = []
        for tx in restantes:
            if len(aceptadas) >= limite:
                break
            try:
                aplicar_transaccion(estado, tx)
                aceptadas.append(tx)
            except ErrorCadena:
                reintentar.append(tx)
        if len(reintentar) == len(
            restantes
        ):  # en esta pasada no entró ninguna: terminamos
            break
        restantes = reintentar
    return aceptadas


# ---------------------------------------------------------------------------
# 2. El nodo (CadenaDeBloques)
# Esta es la parte que sí tiene memoria: guarda la cadena, la mempool y el archivo en disco,
# y usa las reglas de arriba para decidir qué entra y qué no.
# ---------------------------------------------------------------------------


class CadenaDeBloques:
    """Esta clase es la que hace de "blockchain" en nuestro caso: aquí están la cadena, la mempool
    y, si le pasamos una ruta, su copia guardada en disco.

    Sobre los dos estados (`self.estado` y `self.pendiente`):
        Queda uno pensando: ¿por qué dos? Pues porque el estado del blockchain va cambiando con cada bloque, no?
        - `self.estado`: es lo que ya está confirmado dentro de la cadena, bloque por bloque.
        - `self.pendiente`: es `self.estado` más las transacciones que andan esperando en `self.mempool`.
          Con esto evitamos el doble gasto dentro de la mempool: si David ya gastó 5 PYC en una tx que
          aún no se mina, no puede volver a gastarlos en otra tx. Además le permite a una cuenta mandar
          varias tx seguidas (nonce 0, 1, 2...) sin tener que esperar a que minen cada una.
    """

    def __init__(self, ruta: str | None = ARCHIVO_DATOS):
        # El candado (`threading.Lock`) evita que dos hilos modifiquen la cadena o la mempool a la vez.
        self.candado = threading.Lock()
        self.ruta = ruta
        self.cadena: list[Bloque] = [crear_genesis()]
        self.estado = Estado()  # estado según la cadena confirmada
        self.mempool: list[Transaccion] = []  # tx válidas esperando a ser minadas
        self.pendiente = Estado()  # estado + mempool: lo que ya está comprometido
        if ruta and os.path.exists(ruta):
            self.cargar()

    # --- Consultas ---

    def saldo(self, direccion: str, incluir_pendiente: bool = False) -> int:
        """Retorna el saldo de `direccion` en unidades enteras.

        Por defecto mira solo lo confirmado (`self.estado`); si le pasamos `incluir_pendiente=True`
        también cuenta lo que anda en la mempool (útil cuando alguien recibe plata que aún no minan).
        """
        with self.candado:
            estado = self.pendiente if incluir_pendiente else self.estado
            return estado.saldos.get(direccion, 0)

    def siguiente_nonce(self, direccion: str) -> int:
        """Retorna el próximo nonce que le toca usar a `direccion`.

        Ojo: se mira sobre `self.pendiente`, así que una tx que aún está en la mempool ya "ocupa" su nonce
        y la siguiente no puede repetirlo.
        """
        with self.candado:
            return self.pendiente.nonces.get(direccion, 0)

    # --- Transacciones ---

    def agregar_transaccion(self, tx: Transaccion) -> None:
        """Revisa `tx` contra las reglas y, si pasa, la deja esperando en la mempool.

        Aquí es donde entra una transacción nueva al nodo (por ejemplo, cada `enviar(...)` de demo.py
        termina acá). Se valida contra `self.pendiente`, o sea cadena + mempool, no solo contra la cadena.
        """
        with self.candado:
            if len(self.mempool) >= MAX_MEMPOOL:
                raise ErrorCadena("mempool llena")
            aplicar_transaccion(self.pendiente, tx)  # se valida contra cadena + mempool
            self.mempool.append(tx)
            self.guardar()

    def _refrescar_mempool(self, extra: list[Transaccion] | None = None) -> None:
        """Vuelve a armar la mempool y `self.pendiente` desde cero cada vez que cambia la cadena.

        Para explicarlo mejor: cada vez que entra un bloque, las tx que metió ya están confirmadas y
        las que quedan tienen que volver a pasar por las reglas sobre el estado nuevo. Nadie las borra
        a mano: las que ya se minaron o dejaron de ser válidas simplemente no pasan el checklist en `llenar`.
        `extra` es para meter en la fila también las tx huérfanas de una cadena que descartamos.

        Nota: el guion bajo al inicio del nombre (`_refrescar_mempool`) es una convención de Python
        para decir "esto es interno, no lo llamen desde afuera". No es obligatorio ni Python lo exige,
        pero es una forma de avisarle a quien lee.
        """
        candidatas = (extra or []) + self.mempool
        candidatas.sort(
            key=lambda tx: (tx.remitente, tx.nonce)
        )  # cada cuenta en orden de nonce
        self.pendiente = self.estado.copiar()
        self.mempool = llenar(self.pendiente, candidatas, MAX_MEMPOOL)

    # --- Bloques ---

    def minar(self, direccion_minero: str) -> Bloque:
        """Arma el bloque candidato, resuelve la prueba de trabajo y lo mete en la cadena.

        Aquí pasa algo curioso con el candado:
            El bloque se arma DENTRO de `self.candado`, pero la prueba de trabajo se hace POR FUERA.
            ¿Por qué? Porque encontrar el nonce puede tardar un buen rato y no sería justo que el nodo
            quedara congelado sin poder recibir transacciones mientras mina. Eso sí: al terminar
            `agregar_bloque` vuelve a tomar el candado y revisa el bloque otra vez, no le vamos a creer
            ni a lo que acabamos de construir nosotros mismos.
        """
        with self.candado:
            anterior = self.cadena[-1]
            # Priorizamos las tx que pagan más comisión: el minero también tiene que ganarse la vida
            por_comision = sorted(
                self.mempool, key=lambda tx: tx.comision, reverse=True
            )
            txs = llenar(self.estado.copiar(), por_comision, MAX_TX_POR_BLOQUE)
            indice = anterior.indice + 1
            coinbase = Transaccion(
                remitente=COINBASE,
                destinatario=direccion_minero,
                monto=recompensa_bloque(indice) + sum(tx.comision for tx in txs),
                comision=0,
                nonce=indice,
                timestamp=time.time(),
            )
            transacciones = [coinbase] + txs
            timestamp = max(
                time.time(), anterior.timestamp
            )  # garantiza que el tiempo nunca retrocede
            raiz_tx = calcular_raiz_tx(transacciones)

        # Prueba de trabajo POR FUERA del candado: mientras mina, el nodo sigue recibiendo tx.
        prefijo = prefijo_cabecera(indice, timestamp, anterior.hash, raiz_tx)
        nonce = 0
        while not hash_cabecera(prefijo, nonce).startswith(OBJETIVO):
            nonce += 1
            # Cada 10.000 intentos mira si otro bloque ya ocupó este lugar: si sí, no vale la pena seguir
            if nonce % 10_000 == 0 and self.cadena[-1].hash != anterior.hash:
                raise ErrorCadena(
                    "llegó otro bloque mientras minábamos; vuelve a intentarlo"
                )

        bloque = Bloque(
            indice=indice,
            timestamp=timestamp,
            transacciones=transacciones,
            hash_anterior=anterior.hash,
            raiz_tx=raiz_tx,
            nonce=nonce,
            hash=hash_cabecera(prefijo, nonce),
        )
        self.agregar_bloque(
            bloque
        )  # se vuelve a revisar; si otro bloque llegó primero, lanza ErrorCadena
        return bloque

    def agregar_bloque(self, bloque: Bloque) -> None:
        """Revisa `bloque` contra las reglas y, si es válido, lo cuelga al final de la cadena.

        Este es el único camino por el que entra un bloque, sin importar si lo minamos nosotros o
        lo recibimos de otro nodo. Si `validar_bloque` lo rebota, `self.estado` y `self.cadena` ni se enteran.
        """
        with self.candado:
            self.estado = validar_bloque(bloque, self.cadena[-1], self.estado)
            self.cadena.append(bloque)
            self._refrescar_mempool()
            self.guardar()

    def reemplazar_cadena(self, bloques: list[Bloque]) -> bool:
        """Regla de la cadena más larga: si `bloques` es válida y más larga que la nuestra, la adoptamos.

        Para explicarlo mejor: imaginemos que dos mineros encontraron un bloque casi al mismo tiempo y
        cada uno siguió por su lado. ¿Cuál de las dos historias es la buena? La red se pone de acuerdo
        con una regla sencilla: gana la cadena más larga, porque es en la que más trabajo se metió
        (con dificultad fija, más bloques = más trabajo acumulado).

        ACLARACIONES:
            - La cadena nueva se revisa POR FUERA del candado (revisarla entera es lento), pero la
              longitud se vuelve a mirar ADENTRO, porque mientras revisábamos pudo llegar otro bloque.
            - Las tx de los bloques nuestros que se descartaron no se pierden: vuelven a la mempool
              (por eso la lista `huerfanas`, que se pasa como `extra`) si siguen siendo válidas en la cadena nueva.
        """
        bloques = list(bloques)
        if len(bloques) <= len(self.cadena):
            return False
        nuevo_estado = validar_cadena(bloques)  # lo lento se hace sin tener tomado el candado
        with self.candado:
            if len(bloques) <= len(
                self.cadena
            ):  # mientras revisábamos pudo llegar otro bloque, mejor mirar otra vez
                return False
            # Buscamos en qué bloque se separan las dos cadenas (la bifurcación)
            bifurcacion = 0
            while (
                bifurcacion < len(self.cadena)
                and self.cadena[bifurcacion].hash == bloques[bifurcacion].hash
            ):
                bifurcacion += 1
            huerfanas = [
                tx
                for bloque in self.cadena[bifurcacion:]
                for tx in bloque.transacciones[1:]
            ]
            self.cadena = bloques
            self.estado = nuevo_estado
            self._refrescar_mempool(extra=huerfanas)
            self.guardar()
            return True

    # --- Disco (guardar sin que quede a medias, y cargar sin creerle todo al archivo) ---

    def guardar(self) -> None:
        """Guarda la cadena y la mempool en un JSON. Si `self.ruta` es None, no escribe nada.

        ACLARACIÓN:
            Uno diría "pues que sobreescriba `cadena.json` y ya", pero ¿qué pasa si se va la luz a la
            mitad de la escritura? Quedaría un archivo a medias y al recargar se corrompe todo.
            Por eso lo hacemos en 3 pasos: escribimos en un archivo temporal (`.tmp`), le exigimos
            al sistema operativo que de verdad lo baje al disco (`fsync`) y al final lo cambiamos por
            el bueno de un solo golpe (`os.replace`). A eso se le dice que el cambio es "atómico":
            o queda hecho completo, o no queda hecho.
        """
        if not self.ruta:
            return
        datos = {
            "cadena": [bloque.model_dump() for bloque in self.cadena],
            "mempool": [tx.model_dump() for tx in self.mempool],
        }
        ruta_tmp = self.ruta + ".tmp"
        with open(ruta_tmp, "w") as f:
            json.dump(datos, f)
            f.flush()
            os.fsync(
                f.fileno()
            )  # obliga al sistema operativo a escribir en el disco ya (no "luego")
        os.replace(
            ruta_tmp, self.ruta
        )  # cambio atómico: nunca queda un archivo a medias

    def cargar(self) -> None:
        """Carga la cadena y la mempool desde disco, pero sin confiarse de lo que haya ahí guardado.

        El archivo bien podría estar alterado (por ejemplo, si alguien lo editó a mano), así que nada de creerle
        a ciegas: se vuelve a pasar toda la cadena por las reglas y la mempool vuelve a pasar por `llenar`.
        """
        with open(self.ruta) as f:
            datos = json.load(f)
        bloques = [Bloque.model_validate(b) for b in datos["cadena"]]
        self.estado = validar_cadena(
            bloques
        )  # no le creemos al disco: se vuelve a revisar todo
        self.cadena = bloques
        self.mempool = [Transaccion.model_validate(t) for t in datos["mempool"]]
        self._refrescar_mempool()  # y la mempool también vuelve a pasar por las reglas
