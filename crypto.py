"""
crypto.py: Aquí es donde está la criptografía de CryptoDemo, lo lindo o lo feo depende de a quién le pregunten.

Aquí NO hay nada de lo siguiente:
- No hay nada de Transacciones, ni Bloques, ni blockchain (eso está en models.py y blockchain.py).

Aquí solo trabajamos con texto, texto en formato hexadecimal y hashes para ofrecer tres bloques de mousekeherramientas misteriosas que nos ayudarán más tarde:
- sha256_hex: nos permitirá calcular huellas SHA-256 de 64 caracteres.
- raiz_merkle / prueba_merkle / verificar_prueba_merkle: funciones que nos permitirán implementar el árbol de Merkle, una estructura de datos que utilizaremos para resumir y probar transacciones.
- generar_claves / firmar / verificar_firma: firmas digitales con Ed25519.

Sobre la librería `cryptography`:
--------------------------------------------------
Para no reinventar la rueda y garantizar que los algoritmos criptográficos son eficientes y seguros usamos `hashlib` (incluida en Python)
para SHA-256 y la librería `cryptography` para Ed25519.
"""

import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def sha256_hex(texto: str) -> str:
    """Calcula el hash SHA-256 de `texto` y lo devuelve como 64 caracteres hexadecimales (32 bytes).

    Un hash es, en términos generales, una función que recibe como entrada una secuencia cualquiera de bytes
    y devuelve siempre el mismo valor de tamaño fijo si la entrada no cambia.
    Además, es irreversible (desde el hash no se puede reconstruir la entrada) y tiene efecto avalancha
    (si alguien toca un solo bit, el resultado cambia por completo), lo que nos permite detectar si un
    conjunto de datos cambió respecto a un hash de referencia confiable.

    Por ejemplo en SHA-256:
        No importa si le pasamos una palabra o la Biblia entera: la salida de SHA-256 mide SIEMPRE
        exactamente 256 bits, o en otras palabras, 32 bytes (que al pasarlos a texto hexadecimal se ven
        como 64 caracteres). Ojo: eso no es "comprimir", porque desde esos 32 bytes nadie puede recuperar
        la Biblia original; simplemente es una huella de tamaño fijo.
        Por ejemplo:
            - sha256_hex("hola")                  -> 64 caracteres hex (32 bytes)
            - sha256_hex("un bloque con 500 txs") -> también 64 caracteres hex (32 bytes), nunca más largo
    """
    return hashlib.sha256(texto.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Árbol de Merkle
# ¿Antes que nada, qué es un nodo aquí?
# En estructuras de datos (y a diferencia del "nodo" de la red en demo.py), un árbol
# se arma con piezas conectadas entre sí llamadas nodos. En nuestro caso, cada nodo
# no es más que un hash (un texto de 64 caracteres hexadecimales). Hay de 3 tipos:
#     - Nodos hoja: sirven como base y cada uno es `sha256_hex(id_tx)`, es decir, el hash
#       del identificador individual de cada transacción (`id_tx`).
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
#               |   hash(1 + 2)   |       |   hash(3 + 4)   |   <-- Nodos internos
#               +-----------------+       +-----------------+
#                  /           \             /           \
#                 /             \           /             \
#          +------------+  +------------+  +------------+  +------------+
#          |   hoja 1   |  |   hoja 2   |  |   hoja 3   |  |   hoja 4   | <-- Nodos hoja (la base)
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
# Si un nivel tiene cantidad impar de nodos, el último sube sin duplicarse
# (Bitcoin lo duplicaba y eso permitió que dos listas distintas de tx dieran
# la misma raíz: vulnerabilidad CVE-2012-2459).
# ---------------------------------------------------------------------------


def siguiente_nivel(nivel: list[str]) -> list[str]:
    """Construye el nivel superior uniendo nodos de dos en dos(parejitas); si queda uno impar, sube tal cual."""
    padres = []
    for i in range(0, len(nivel) - 1, 2):
        padres.append(sha256_hex(nivel[i] + nivel[i + 1]))
    if len(nivel) % 2 == 1:
        padres.append(nivel[-1])  # sin duplicar el último nodo (evita CVE-2012-2459) (cortesia de la IA)
    return padres


def raiz_merkle(ids_tx: list[str]) -> str:
    """Calcula la raíz de Merkle (64 caracteres hex) a partir de la lista ordenada de `id_tx`.

    Si la lista está vacía (como en el bloque génesis, el primero), devuelve el hash de una entrada vacía.
    """
    if len(ids_tx) == 0:
        return sha256_hex("")
    nivel = [sha256_hex(id_tx) for id_tx in ids_tx]
    while len(nivel) > 1:
        nivel = siguiente_nivel(nivel)
    return nivel[0]


def prueba_merkle(ids_tx: list[str], indice: int) -> list[tuple[str, str]]:
    """Devuelve los hashes hermanos necesarios para subir desde `ids_tx[indice]` hasta la raíz.

    Cada paso es una tupla `(lado_del_hermano, hash_hermano)`. Guardamos el lado porque
    al juntar dos nodos el orden cambia el resultado: hay que saber si el
    hermano iba a la izquierda o a la derecha de nuestro nodo para reconstruir el camino bien.
    (la IA nos ayudó en esta parte)
    """
    nivel = [sha256_hex(id_tx) for id_tx in ids_tx]
    prueba = []
    while len(nivel) > 1:
        # Si nuestro índice es par (0, 2, 4...), su pareja está a la derecha (+1); si es impar, a la izquierda (-1)
        if indice % 2 == 0:
            hermano = indice + 1
            lado = "derecha"
        else:
            hermano = indice - 1
            lado = "izquierda"
        if hermano < len(nivel):  # el último de un nivel impar sube solo, no tiene hermano
            prueba.append((lado, nivel[hermano]))
        nivel = siguiente_nivel(nivel)
        indice = indice // 2  # posición que ocupa nuestro nodo en el nivel de arriba
    return prueba


def verificar_prueba_merkle(id_tx: str, prueba: list[tuple[str, str]], raiz: str) -> bool:
    """Recalcula el camino desde `id_tx` usando `prueba` y comprueba si llega exactamente a `raiz`."""
    nodo = sha256_hex(id_tx)
    for lado, hermano in prueba:
        if lado == "derecha":
            nodo = sha256_hex(nodo + hermano)
        else:
            nodo = sha256_hex(hermano + nodo)
    return nodo == raiz


# ---------------------------------------------------------------------------
# Firmas digitales Ed25519
# Usamos criptografía asimétrica de curva elíptica (Ed25519):
#   - Clave privada: 32 bytes (64 caracteres hexadecimales) -> secreta, sirve para firmar(si uno da papaya y se la roban realmente la criptografia ya no sirve pa nada).
#   - Clave pública: 32 bytes (64 caracteres hexadecimales) -> se deriva de la privada y sirve para verificar, imaginenlo como un numero de cuenta hay que saber a donde enviar la plata.
#   - Firma:         64 bytes (128 caracteres hexadecimales) -> prueba que el dueño de la privada autorizó ese mensaje.
# ---------------------------------------------------------------------------


def generar_claves() -> tuple[str, str]:
    """Genera un par nuevo `(clave_privada_hex, clave_publica_hex)`. Ojo: la privada nunca se comparte.

    La pública se deriva de la privada y es de un solo sentido: con la privada siempre se obtiene la misma pública, pero a partir
    de la pública no es viable computacionalmente hablando en un tiempo razonable calcular la privada,
    mientras no hablemos de cuántica o mkdas pa gente más pepa :c
    """
    privada = Ed25519PrivateKey.generate()
    privada_hex = privada.private_bytes_raw().hex()
    publica_hex = privada.public_key().public_bytes_raw().hex()
    return privada_hex, publica_hex


def firmar(privada_hex: str, mensaje: str) -> str:
    """Firma `mensaje` (por ejemplo, `tx.hash_a_firmar()`) con la clave privada.

    Devuelve la firma Ed25519 como 128 caracteres hexadecimales (64 bytes).
    """
    privada = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(privada_hex))
    return privada.sign(mensaje.encode()).hex()


def verificar_firma(publica_hex: str, firma_hex: str, mensaje: str) -> bool:
    """Devuelve True si `firma_hex` fue generada por la clave privada asociada a `publica_hex` para `mensaje`.

    ACLARACIÓN:
        Capturamos cualquier `Exception` (firma falsa, mensaje alterado o hexadecimal mal formado)
        para que un dato basura nunca rompa el nodo: simplemente se rechaza devolviendo False,
        facilita enormemente el manejo.
    """
    try:
        publica = Ed25519PublicKey.from_public_bytes(bytes.fromhex(publica_hex))
        publica.verify(bytes.fromhex(firma_hex), mensaje.encode())
        return True
    except Exception:
        return False
