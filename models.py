"""
models.py: Este archivo contiene el modelo de datos que seguira toda Transaccion y/o Bloque.

Aqui NO se incluye logica que permita determinar si una transacción es válida o no(eso está en blockchain.py).
Unicamente dice qué campos tiene cada cosa y de qué tipo es cada campo.

Utilizamos algunas librerias bien conocidas que no se enseñáron durante el curso, pero en concreto quiero
dedicar un espacio aqui para explicar una: Pydantic

¿Qué hace Pydantic?
--------------------------------------------------
Permite escribir una clase con sus campos y sus tipos, y revisa los tipos
sin logica manual cada vez que creamos un objeto(en python todo valor es un objeto), por ejemplo, si tenemos:

    tx = Transaccion(remitente="ab12...", destinatario="cd34...", monto=5, comision=1,
                     nonce=0, timestamp=1764547200.0)        # funciona

    Transaccion(..., monto="5", ...)      # error: monto debe ser int, no texto
    Transaccion(..., monto=5, color="x")  # error: el campo "color" no existe

En este proyecto usamos solo dos funciones de Pydantic:

    tx.model_dump()                     objeto  ->  diccionario (para guardar o enviar como JSON)
    Transaccion.model_validate(datos)   diccionario  ->  objeto (revisando todos los tipos)

(ejemplo creado con ayuda de IA)
"""

from pydantic import BaseModel, ConfigDict

from config import ID_RED, COINBASE
from crypto import json_canonico, raiz_merkle, sha256_hex, verificar_firma


# Reglas que Pydantic aplica a cada Transaccion y a cada Bloque:
REGLAS = ConfigDict(
    strict=True,  # sin conversiones: "5", 5.0 o True NO se aceptan donde va un int
    extra="forbid",  # un campo que no existe en la clase arroja un error
    frozen=True,  # Esto significa que después de creado un objeto a partir de las clases aqui definidas no se puede modificar
    allow_inf_nan=False,  # un float no puede ser NaN ni infinito dentro de los campos de las clases
)


# ---------------------------------------------------------------------------
# Transacción: "el remitente le envía un monto al destinatario, y paga una comisión"
# ---------------------------------------------------------------------------


class Transaccion(BaseModel):
    """Cada transaccion debera tener al menos los siguientes datos(se usara tx como abreviatura por convencion y simplicidad en algunas partes desde aqui)

    Sobre el campo `nonce`:
        Actúa como un contador secuencial por cuenta (0, 1, 2...) que permite evitar ataques simples de repeticion
        Para explicarlo mejor: Supongamos que le enviamos 10 monedas a alguien, sin nonce ese alguien podría copiar
        la transacción firmada y reenviarla a la red 5 veces para cobrarnos 50 monedas. Con este contador, la red
        rechaza cualquier tx cuyo nonce ya haya sido utilizado.
    """

    model_config = REGLAS

    remitente: str  # Representa la clave publica de quien envia (64 caracteres en hexadecimal) o "COINBASE"
    destinatario: str  # Representa la clave pública de quien recibe (64 caracteres en hexadecimal)
    monto: int  # cuánto se envia o mas concretamente cuantas criptos se envian
    comision: (
        int  # comisión para el minero (necesitan un incentivo como todos en la vida)
    )
    nonce: (
        int  # 0 en la primera tx de esa cuenta, 1 en la segunda, etc. Cortesia de la IA
    )
    timestamp: float  # Momento exacto en que se creo o ocurrio la transaccion presentado como una marca de tiempo Unix (segundos desde 1970)
    firma: str = (
        ""  # firma del remitente (128 caracteres hexadecimal). Vacía en la COINBASE
    )

    def es_coinbase(self) -> bool:
        """La coinbase es la tx especial que crea monedas nuevas para el minero."""
        return self.remitente == COINBASE

    def hash_a_firmar(self) -> str:
        """Calcula el hash que el remitente debe firmar con su clave privada.

        ACLARACIONES:
            - A una función dentro de una clase se le llama método (se usará así de ahora en adelante).
            - Este método NO genera la firma digital (eso lo hace `firmar()` en crypto.py);
              solo produce el mensaje resumido que se va a firmar.
            - Se calcula con todos los campos excepto `firma`, más el identificador de la red (`ID_RED`).
              Se excluye `firma` porque al momento de firmar todavía no existe (sería circular
              que el hash dependiera de la propia firma) y, cuando otro nodo verifica la tx,
              el campo `firma` ya viene lleno: quitarlo garantiza que el hash calculado al firmar
              y al verificar sea exactamente el mismo.
            - El prefijo "PYC-TX" indica que estos datos son una transacción y no otro tipo de mensaje
              (separa el dominio para que una firma de tx no pueda reutilizarse en otro contexto)."""
        datos = self.model_dump()
        del datos["firma"]
        datos["id_red"] = ID_RED
        return sha256_hex(b"PYC-TX" + json_canonico(datos))

    def id_tx(self) -> str:
        """Aqui se calculara el número de identificación de la transaccion que debera ser unico
        y para ello se obtendra calculando un hash que considerara todos sus campos.
        (A diferencia de la funcion anterior)"""
        return sha256_hex(json_canonico(self.model_dump()))

    def tiene_firma_valida(self) -> bool:
        return verificar_firma(self.remitente, self.firma, self.hash_a_firmar())


# ---------------------------------------------------------------------------
# Bloque: Es un Conjunto de transacciones cada uno encadenado al bloque anterior
# En la teoria clasica las transacciones no se añaden directo al blockchain sino que primero van al "mempool"
# desde alli un minero que logre pasar la prueba de trabajo las añade en bloques al blockchain
# ---------------------------------------------------------------------------


class Bloque(BaseModel):
    """Agrupa un conjunto de transacciones validadas y las encadena al bloque anterior.

    Sobre el campo `nonce`:
        A diferencia del nonce de una transacción (que es un contador de cuenta), aquí es
        un número arbitrario que el minero va cambiando por prueba y error (0, 1, 2, 3...)
        para resolver la Prueba de Trabajo o Proof of Work.

        Para explicarlo mejor: como los datos del bloque son fijos, su hash siempre daría
        el mismo resultado. El minero cambia este número miles de veces hasta encontrar uno
        que genere un hash válido según la dificultad de la red (por ejemplo, que empiece
        por cierta cantidad de ceros).
    """

    model_config = REGLAS

    indice: int  # posición en la cadena: 0 es el primer bloque
    timestamp: float  # Marca de tiempo Unix fijada por el minero al preparar el bloque (antes de la prueba de trabajo)
    transacciones: list[
        Transaccion
    ]  # Todo bloque debe contener un conjunto de transacciones en este caso como una lista. La primera siempre es la coinbase
    hash_anterior: str  # hash del bloque anterior: así se encadenan
    raiz_tx: str  # un solo hash que resume todas las transacciones
    nonce: int  # el número que encontró el minero (prueba de trabajo)
    hash: str  # hash de este bloque

    def calcular_hash(self) -> str:
        """Aqui recalculamos el hash a partir de los datos del bloque para tener una referencia para contrastar con el campo`hash`
        No sin antes crear una cabecera que sera propia a todo bloque e incluira algunos de sus datos"""
        prefijo = prefijo_cabecera(
            self.indice, self.timestamp, self.hash_anterior, self.raiz_tx
        )
        return hash_cabecera(prefijo, self.nonce)


# ---------------------------------------------------------------------------
# Hashes de un bloque
# ---------------------------------------------------------------------------


def calcular_raiz_tx(transacciones: list[Transaccion]) -> str:
    """Raíz del árbol de Merkle de las transacciones (implementado en crypto.py).
    Resume criptográficamente todas las transacciones en un único hash irreversible de 64 caracteres hex (raiz_tx).
    De modo que si cambia un solo dato de una transacción, esta raíz cambia por completo."""
    ids_tx = [tx.id_tx() for tx in transacciones]
    return raiz_merkle(ids_tx)


def prefijo_cabecera(
    indice: int, timestamp: float, hash_anterior: str, raiz_tx: str
) -> bytes:
    """La cabecera del bloque SIN el nonce.
    Al minar se prueban miles de nonces (unos 65.000 en promedio); la cabecera es siempre la misma,
    así que se prepara una sola vez y luego solo se le pega cada nonce."""
    cabecera = {
        "indice": indice,
        "timestamp": timestamp,
        "hash_anterior": hash_anterior,
        "raiz_tx": raiz_tx,
    }
    return json_canonico(cabecera) + b"|"


def hash_cabecera(prefijo: bytes, nonce: int) -> str:
    return sha256_hex(prefijo + str(nonce).encode())
