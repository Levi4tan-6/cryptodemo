"""
models.py: Este archivo contiene el modelo de datos que seguira toda Transaccion y/o Bloque.

Aqui NO se incluye logica que permita determinar si una transacción es válida o no(eso está en blockchain.py).
Unicamente dice qué campos tiene cada cosa.
"""

from config import COINBASE
from crypto import raiz_merkle, sha256_hex, verificar_firma


# ---------------------------------------------------------------------------
# Transacción: "el remitente le envía un monto al destinatario, y paga una comisión"
# ---------------------------------------------------------------------------


class Transaccion:
    """Cada transaccion debera tener al menos los siguientes datos(se usara tx como abreviatura por convencion y simplicidad en algunas partes desde aqui)

    Sobre el campo `nonce`:
        Actúa como un contador secuencial por cuenta (0, 1, 2...) que permite evitar ataques simples de repeticion
        Para explicarlo mejor: Supongamos que le enviamos 10 monedas a alguien, sin nonce ese alguien podría copiar
        la transacción firmada y reenviarla a la red 5 veces para cobrarnos 50 monedas. Con este contador, la red
        rechaza cualquier tx cuyo nonce ya haya sido utilizado.
    """

    def __init__(self, remitente: str, destinatario: str, monto: int, comision: int, nonce: int, firma: str = ""):
        self.remitente = remitente  # Representa la clave publica de quien envia (64 caracteres en hexadecimal) o "COINBASE"
        self.destinatario = destinatario  # Representa la clave pública de quien recibe (64 caracteres en hexadecimal)
        self.monto = monto  # cuánto se envia o mas concretamente cuantas criptos se envian
        self.comision = comision  # comisión para el minero (necesitan un incentivo como todos en la vida)
        self.nonce = nonce  # 0 en la primera tx de esa cuenta, 1 en la segunda, etc. Cortesia de la IA
        self.firma = firma  # firma del remitente (128 caracteres hexadecimal). Vacía en la COINBASE

    def es_coinbase(self) -> bool:
        """La coinbase es la tx especial que crea monedas nuevas para el minero."""
        return self.remitente == COINBASE

    def hash_a_firmar(self) -> str:
        """Calcula el hash que el remitente debe firmar con su clave privada.

        ACLARACIONES:
            - A una función dentro de una clase se le llama método (se usará así de ahora en adelante).
            - Este método NO genera la firma digital (eso lo hace `firmar()` en crypto.py);
              solo produce el mensaje resumido que se va a firmar.
            - Se calcula con todos los campos excepto `firma`.
              Se excluye `firma` porque al momento de firmar todavía no existe (sería circular
              que el hash dependiera de la propia firma) y, cuando otro nodo verifica la tx,
              el campo `firma` ya viene lleno: quitarlo garantiza que el hash calculado al firmar
              y al verificar sea exactamente el mismo."""
        return sha256_hex(f"{self.remitente}|{self.destinatario}|{self.monto}|{self.comision}|{self.nonce}")

    def id_tx(self) -> str:
        """Aqui se calculara el número de identificación de la transaccion que debera ser unico
        y para ello se obtendra calculando un hash que considerara todos sus campos.
        (A diferencia de la funcion anterior)"""
        return sha256_hex(self.hash_a_firmar() + self.firma)

    def tiene_firma_valida(self) -> bool:
        return verificar_firma(self.remitente, self.firma, self.hash_a_firmar())


# ---------------------------------------------------------------------------
# Bloque: Es un Conjunto de transacciones cada uno encadenado al bloque anterior
# En la teoria clasica las transacciones no se añaden directo al blockchain sino que primero van al "mempool"
# desde alli un minero que logre pasar la prueba de trabajo las añade en bloques al blockchain
# ---------------------------------------------------------------------------


class Bloque:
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

    def __init__(self, indice: int, transacciones: list[Transaccion], hash_anterior: str, raiz_tx: str,
                 nonce: int = 0, hash: str = ""):
        self.indice = indice  # posición en la cadena: 0 es el primer bloque
        self.transacciones = transacciones  # Todo bloque debe contener un conjunto de transacciones en este caso como una lista. La primera siempre es la coinbase
        self.hash_anterior = hash_anterior  # hash del bloque anterior: así se encadenan
        self.raiz_tx = raiz_tx  # un solo hash que resume todas las transacciones
        self.nonce = nonce  # el número que encontró el minero (prueba de trabajo)
        self.hash = hash  # hash de este bloque

    def calcular_hash(self) -> str:
        """Aqui recalculamos el hash a partir de los datos del bloque para tener una referencia para contrastar con el campo`hash`
        No sin antes crear una cabecera que sera propia a todo bloque e incluira algunos de sus datos"""
        return sha256_hex(f"{self.indice}|{self.hash_anterior}|{self.raiz_tx}|{self.nonce}")


def calcular_raiz_tx(transacciones: list[Transaccion]) -> str:
    """Raíz del árbol de Merkle de las transacciones (implementado en crypto.py).
    Resume criptográficamente todas las transacciones en un único hash irreversible de 64 caracteres hex (raiz_tx).
    De modo que si cambia un solo dato de una transacción, esta raíz cambia por completo."""
    return raiz_merkle([tx.id_tx() for tx in transacciones])
