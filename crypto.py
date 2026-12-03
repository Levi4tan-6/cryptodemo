"""
crypto.py: Aquí es donde está la criptografía de CryptoDemo, lo lindo o lo feo depende de a quién le pregunten.

Aquí NO hay nada de lo siguiente:
- No hay nada de Transacciones, ni Bloques, ni blockchain (eso está en models.py y blockchain.py).

Aquí solo trabajamos con bytes, texto en formato hexadecimal y hashes para ofrecer cuatro bloques de mousekeherramientas misteriosas que nos ayudarán más tarde:
- json_canonico: convierte datos de Python en bytes SIEMPRE idénticos (imprescindible antes de hashear o firmar).
- sha256_hex / es_hex: nos permitirán calcular huellas SHA-256 de 64 caracteres mientras validamos el formato hexadecimal.
- raiz_merkle / prueba_merkle / verificar_prueba_merkle: funciones que nos permitirán implementar el árbol de Merkle, una estructura de datos que utilizaremos para resumir y probar transacciones.
- generar_claves / clave_publica_de / firmar / verificar_firma: firmas digitales con Ed25519.

Sobre la librería `cryptography`:
--------------------------------------------------
Para no reinventar la rueda y garantizar que los algoritmos criptográficos son eficientes y seguros usamos `hashlib` (incluida en Python)
para SHA-256 y la librería `cryptography` para Ed25519.
"""

import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Exportamos las claves como 32 bytes crudos (64 caracteres en formato hexadecimal), sin envoltorios PEM ni cabeceras extra.
RAW = serialization.Encoding.Raw


def json_canonico(datos) -> bytes:
    """Convierte un objeto de Python en bytes SIEMPRE iguales si se introduce el mismo contenido.

    Para explicarlo mejor: en JSON, `{"a": 1, "b": 2}` y `{"b": 2, "a": 1}` parecen lo mismo pero,
    a decir verdad, producen hashes SHA-256 completamente diferentes.

    Un hash es, en términos generales, una función que recibe como entrada una secuencia cualquiera de bytes
    y devuelve siempre el mismo valor de tamaño fijo si la entrada no cambia (el texto hexadecimal es solo la
    forma legible de escribir esos bytes; más abajo en el árbol de Merkle trabajamos con los bytes crudos).
    Además, es irreversible (desde el hash no se puede reconstruir la entrada) y tiene efecto avalancha
    (si alguien toca un solo bit, el resultado cambia por completo), lo que nos permite detectar si un
    conjunto de datos cambió respecto a un hash de referencia confiable.

    Por ejemplo en SHA-256:
        No importa si le pasamos una palabra o la Biblia entera: la salida de SHA-256 mide SIEMPRE
        exactamente 256 bits, o en otras palabras, 32 bytes (que al pasarlos a texto hexadecimal se ven
        como 64 caracteres). Ojo: eso no es "comprimir", porque desde esos 32 bytes nadie puede recuperar
        la Biblia original; simplemente es una huella de tamaño fijo.
        Por ejemplo:
            - sha256_hex(b"hola")                  -> 64 caracteres hex (32 bytes)
            - sha256_hex(b"un bloque con 500 txs") -> también 64 caracteres hex (32 bytes), nunca más largo

    Con `sort_keys=True` estamos volcando "datos" al formato JSON mientras fijamos el orden de las llaves,
    con `separators=(",", ":")` quitamos espacios variables y con `allow_nan=False` impedimos valores
    inválidos como NaN o Infinity, así el mismo contenido siempre genera el mismo hash.
    """
    texto = json.dumps(datos, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return texto.encode()


def sha256_hex(datos: bytes) -> str:
    """Calcula el hash SHA-256 de `datos` y lo devuelve como 64 caracteres hexadecimales (32 bytes).

    Insisto: es determinista (para los mismos bytes se genera el mismo hash), irreversible (desde el hash
    no se puede recuperar la entrada) y tiene efecto avalancha (cambiar un solo bit en la entrada cambia
    el resultado por completo).
    """
    return hashlib.sha256(datos).hexdigest()


def es_hex(texto: str, longitud: int) -> bool:
    """Devuelve True si `texto` tiene exactamente `longitud` caracteres hexadecimales en MINÚSCULA.

    ACLARACIÓN:
        Exigir minúsculas evita que la misma clave pública aparezca como dos cuentas diferentes
        en el diccionario de saldos (por ejemplo, `"AB12..."` y `"ab12..."` serían la misma llave
        criptográfica, pero Python las trataría como dos strings diferentes y se complicaría todo).
    """
    return len(texto) == longitud and all(c in "0123456789abcdef" for c in texto)


# ---------------------------------------------------------------------------
# Árbol de Merkle
# ¿Antes que nada, qué es un nodo aquí?
# En estructuras de datos (y a diferencia del "nodo" de la red en demo.py), un árbol
# se arma con piezas conectadas entre sí llamadas nodos. En nuestro caso, cada nodo
# no es más que un hash (una secuencia de 32 bytes). Hay de 3 tipos:
#     - Nodos hoja: sirven como base y cada uno es `hash_hoja(id_tx)`, es decir, el hash
#       (con prefijo 0x00) del identificador individual de cada transacción (`id_tx`).
#     - Nodos internos (o padres): nacen de juntar dos nodos de abajo y volverlos a hashear.
#     - Nodo raíz (`raiz_tx`): es el último nodo que queda arriba del todo y resume el árbol entero.
#
#
#                         +-----------------------+
#                         |  Nodo Raíz (raiz_tx)  |
#                         +-----------------------+
#                            /                 \
#                           /                   \
#               +-----------------+       +-----------------+
#               | hash_nodo(1, 2) |       | hash_nodo(3, 4) |   <-- Nodos internos
#               +-----------------+       +-----------------+
#                  /           \             /           \
#                 /             \           /             \
#          +------------+  +------------+  +------------+  +------------+
#          | hash_hoja 1|  | hash_hoja 2|  | hash_hoja 3|  | hash_hoja 4| <-- Nodos hoja (la base)
#          +------------+  +------------+  +------------+  +------------+
#                 |               |               |               |
#               tx 1            tx 2            tx 3            tx 4
#
# (arte ascii cortesía de la IA)
#
# Las hojas se calculan a partir del `id_tx` de cada transacción. Se emparejan de dos en dos y se
# hashean hacia arriba hasta quedar con un único hash al que llamaremos por convención la raíz (`raiz_tx`),
# como en el club de la pelea debe quedar al menos alguien en pie, aqui no tenemos narrador asi que lo que queda en pie es la raiz.
# Con esa raíz y solo unos pocos hashes "hermanos" (la prueba de Merkle),
# cualquiera puede verificar que una tx pertenece a un bloque sin descargar el resto.
#
# Decisiones de seguridad importantes:
#   - Prefijo 0x00 para hojas y 0x01 para nodos internos (separación de dominio):
#     evita que un atacante haga pasar un nodo interno del árbol por una hoja.
#   - Si un nivel tiene cantidad impar de nodos, el último sube sin duplicarse
#     (Bitcoin lo duplicaba y eso permitió que dos listas distintas de tx dieran
#     la misma raíz: vulnerabilidad CVE-2012-2459).
# ---------------------------------------------------------------------------


def hash_hoja(id_tx: str) -> bytes:
    """Hashea una hoja del árbol con el prefijo 0x00 y devuelve los 32 bytes crudos (`.digest()`).

    Usamos bytes crudos mientras subimos por el árbol porque ocupan la mitad que el texto en hexadecimal;
    al final del todo se convierte la raíz a texto hexadecimal para guardarla bonita.
    """
    return hashlib.sha256(b"\x00" + bytes.fromhex(id_tx)).digest()


def hash_nodo(izquierda: bytes, derecha: bytes) -> bytes:
    """Combina dos nodos hijos con el prefijo 0x01. El orden importa: (A, B) != (B, A)."""
    return hashlib.sha256(b"\x01" + izquierda + derecha).digest()


def siguiente_nivel(nivel: list[bytes]) -> list[bytes]:
    """Construye el nivel superior uniendo nodos de dos en dos(parejitas); si queda uno impar, sube tal cual."""
    padres = []
    for i in range(0, len(nivel) - 1, 2):
        padres.append(hash_nodo(nivel[i], nivel[i + 1]))
    if len(nivel) % 2 == 1:
        padres.append(
            nivel[-1]
        )  # sin duplicar el último nodo (evita CVE-2012-2459) (cortesia de la IA)
    return padres


def raiz_merkle(ids_tx: list[str]) -> str:
    """Calcula la raíz de Merkle (64 caracteres hex) a partir de la lista ordenada de `id_tx`.

    Si la lista está vacía (como en el bloque génesis, el primero), devuelve el hash de una entrada vacía.
    """
    if not ids_tx:
        return sha256_hex(b"")
    nivel = [hash_hoja(id_tx) for id_tx in ids_tx]
    while len(nivel) > 1:
        nivel = siguiente_nivel(nivel)
    return nivel[0].hex()


def prueba_merkle(ids_tx: list[str], indice: int) -> list[tuple[str, str]]:
    """Devuelve los hashes hermanos necesarios para subir desde `ids_tx[indice]` hasta la raíz.

    Cada paso es una tupla `(lado_del_hermano, hash_hermano_hex)`. Guardamos el lado porque
    en `hash_nodo(izquierda, derecha)` el orden cambia el resultado: hay que saber si el
    hermano iba a la izquierda o a la derecha de nuestro nodo para reconstruir el camino bien.
    (la IA nos ayudó en esta parte)
    """
    nivel = [hash_hoja(id_tx) for id_tx in ids_tx]
    prueba = []
    while len(nivel) > 1:
        # Si nuestro índice es par (0, 2, 4...), su pareja está a la derecha (+1); si es impar, a la izquierda (-1)
        hermano = indice + 1 if indice % 2 == 0 else indice - 1
        if hermano < len(
            nivel
        ):  # el último de un nivel impar sube solo, no tiene hermano
            lado = "derecha" if indice % 2 == 0 else "izquierda"
            prueba.append((lado, nivel[hermano].hex()))
        nivel = siguiente_nivel(nivel)
        indice = indice // 2  # posición que ocupa nuestro nodo en el nivel de arriba
    return prueba


def verificar_prueba_merkle(
    id_tx: str, prueba: list[tuple[str, str]], raiz: str
) -> bool:
    """Recalcula el camino desde `id_tx` usando `prueba` y comprueba si llega exactamente a `raiz`."""
    nodo = hash_hoja(id_tx)
    for lado, hermano_hex in prueba:
        hermano = bytes.fromhex(hermano_hex)
        if lado == "derecha":
            nodo = hash_nodo(nodo, hermano)
        else:
            nodo = hash_nodo(hermano, nodo)
    return nodo.hex() == raiz


# ---------------------------------------------------------------------------
# Firmas digitales Ed25519
# Usamos criptografía asimétrica de curva elíptica (Ed25519):
#   - Clave privada: 32 bytes (64 caracteres hexadecimales) -> secreta, sirve para firmar(si uno da papaya y se la roban realmente la criptografia ya no sirve pa nada).
#   - Clave pública: 32 bytes (64 caracteres hexadecimales) -> se deriva de la privada y sirve para verificar, imaginenlo como un numero de cuenta hay que saber a donde enviar la plata.
#   - Firma:         64 bytes (128 caracteres hexadecimales) -> prueba que el dueño de la privada autorizó ese mensaje.
# ---------------------------------------------------------------------------


def generar_claves() -> tuple[str, str]:
    """Genera un par nuevo `(clave_privada_hex, clave_publica_hex)`. Ojo: la privada nunca se comparte."""
    clave_privada = Ed25519PrivateKey.generate()
    # NoEncryption() exporta los bytes sin contraseña (práctico para una demo que tiene más propósito pedagógico que otra cosa)
    bytes_privados = clave_privada.private_bytes(
        RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return bytes_privados.hex(), clave_publica_de(bytes_privados.hex())


def clave_publica_de(privada_hex: str) -> str:
    """Deriva la clave pública a partir de una clave privada.

    Es de un solo sentido: con la privada siempre se obtiene la misma pública, pero a partir
    de la pública no es viable computacionalmente hablando en un tiempo razonable calcular la privada,
    mientras no hablemos de cuántica o mkdas pa gente más pepa :c
    """
    clave_privada = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(privada_hex))
    return (
        clave_privada.public_key()
        .public_bytes(RAW, serialization.PublicFormat.Raw)
        .hex()
    )


def firmar(privada_hex: str, mensaje_hex: str) -> str:
    """Firma los bytes de `mensaje_hex` (por ejemplo, `tx.hash_a_firmar()`) con la clave privada.

    Devuelve la firma Ed25519 como 128 caracteres hexadecimales (64 bytes).
    """
    clave_privada = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(privada_hex))
    return clave_privada.sign(bytes.fromhex(mensaje_hex)).hex()


def verificar_firma(publica_hex: str, firma_hex: str, mensaje_hex: str) -> bool:
    """Devuelve True si `firma_hex` fue generada por la clave privada asociada a `publica_hex` para `mensaje_hex`.

    ACLARACIÓN:
        Capturamos tanto `InvalidSignature` (firma falsa o mensaje alterado) como `ValueError`
        (hexadecimal mal formado o longitud incorrecta de bytes) para que un dato basura nunca
        rompa el nodo: simplemente se rechaza devolviendo False, facilita enormemente el manejo.
    """
    try:
        clave_publica = Ed25519PublicKey.from_public_bytes(bytes.fromhex(publica_hex))
        clave_publica.verify(bytes.fromhex(firma_hex), bytes.fromhex(mensaje_hex))
        return True
    except (InvalidSignature, ValueError):
        return False
