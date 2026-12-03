# CryptoDemo (PYC)

**CryptoDemo**, cuya moneda tiene el símbolo PYC.

Este repo continue un Prototipo educativo de una criptomoneda escrito en Python. 
Implementa las piezasccentrales de una blockchain (transacciones firmadas, bloques encadenados por
hash, prueba de trabajo y consenso por la cadena más larga) y se concentra en
evitar los errores de seguridad en los que suelen caer los proyectos pequeños.

## Cómo correrlo

Requisitos: **Python 3.10 o superior** (el código usa la sintaxis `str | None`, que no existe en 3.9).
Se recomienda crear y ejcutar los comandos dados a continuacion en un entorno virtual si quieren usar
herramientas como uv ahi no me meto yo

```bash
pip install -r requirements.txt
python demo.py
```

`demo.py` muestra el flujo de como funciona la cripto en la terminal: crea billeteras, mina bloques,
envía monedas, muestra cuatro trampas que la red rechaza y una prueba de Merkle.
Con `PAUSAR = True` que sirve como flag y se encuentra al inicio del archivo, el programa espera un Enter entre pasos.

## Cómo funciona una criptomoneda, en cinco ideas

1. **Un libro contable compartido.** El blockchain no es mas que una lista de bloques donde cada
   bloque contiene transacciones, por ejemplo "Trump le envía 5 monedas a Epstein"
2. **Firmas digitales.** Cada usuario tiene una clave privada (secreta) y una pública
   (su dirección). Solo quien tiene la privada puede firmar una transacción que gaste
   sus monedas, y cualquiera puede verificar la firma con la pública.
3. **Bloques encadenados por hash.** Cada bloque guarda el hash del anterior. Cambiar
   cualquier dato de un bloque cambia su hash y rompe todos los bloques siguientes.
4. **Prueba de trabajo.** Para agregar un bloque hay que encontrar un número al que por convencion denominamos nonce que
   haga que el hash del bloque empiece con varios ceros. Encontrarlo cuesta muchos
   intentos y verificarlo cuesta uno. Quien lo encuentra recibe monedas nuevas(es la unica forma de crearlas).
5. **Consenso.** Si dos nodos tienen cadenas distintas, gana la cadena válida más larga
   (la que acumula más trabajo).

Diferencia con Bitcoin: Bitcoin registra "monedas sin gastar" (modelo UTXO). CryptoDemo usa
cuentas con saldo y un nonce por cuenta, como Ethereum, porque es más fácil de seguir.

## Estructura

| Archivo | Responsabilidad |
|---|---|
| `config.py` | Parámetros de la red: recompensa, halving, dificultad, comisión mínima, límites |
| `crypto.py` | JSON canónico, SHA-256, árbol de Merkle y firmas Ed25519 |
| `models.py` | Forma de los datos: `Transaccion` y `Bloque` (validación de tipos con Pydantic) |
| `blockchain.py` | Reglas de validación, mempool, minado, cadena más larga y guardado en disco |
| `demo.py` | Demostración en la terminal |

## Parámetros

| Parámetro | Valor |
|---|---|
| Unidad mínima | 1 PYC = 100.000.000 unidades (todo se guarda como entero) |
| Recompensa por bloque | 50 PYC, se divide entre 2 cada 1.000 bloques |
| Dificultad | el hash del bloque debe empezar con `0000` |
| Comisión mínima | 1 unidad |
| Transacciones por bloque | máximo 10 (más la coinbase), las de mayor comisión primero |

## Reglas de validación

Ninguna transacción entra a la mempool ni ningún bloque a la cadena sin cumplir todas:

**Transacción** (`aplicar_transaccion` en `blockchain.py`)
1. `monto > 0` y `comision >= COMISION_MINIMA`.
2. `remitente != destinatario`.
3. Firma Ed25519 válida.
4. `nonce` igual al esperado para esa cuenta (impide repetir una transacción vieja).
5. Saldo suficiente, descontando lo ya comprometido en la mempool.

**Bloque** (`validar_bloque` en `blockchain.py`)
1. `indice` = índice del bloque anterior + 1.
2. `hash_anterior` = hash del bloque anterior.
3. `raiz_tx` coincide con la raíz de Merkle de sus transacciones.
4. El hash coincide con la cabecera y cumple la dificultad.
5. Exactamente una coinbase, al principio, por exactamente recompensa + comisiones.
6. Todas las demás transacciones son válidas, aplicadas en orden.

## Decisiones de diseño

- **Solo enteros para el dinero.** Los `float` tienen errores de redondeo (`0.1 + 0.2 != 0.3`).
- **JSON canónico** (llaves ordenadas, sin espacios). El mismo dato produce siempre los
  mismos bytes y, por tanto, el mismo hash.
- **El nombre de la red va dentro de cada firma.** Una transacción firmada para otra red
  que use este mismo código no es válida aquí.
- **Claves en hexadecimal minúscula únicamente.** Si no, una misma clave tendría dos cuentas.
- **Árbol de Merkle** con prefijos distintos para hojas y nodos internos, y sin duplicar el
  último nodo de un nivel impar (el error CVE-2012-2459 de Bitcoin). Permite demostrar que
  una transacción está en un bloque con unos pocos hashes, sin descargar el bloque entero.
- **La coinbase se acredita al final del bloque**, para que el minero no gaste en el mismo
  bloque lo que gana en él.
- **Un lock** impide que dos hilos modifiquen la cadena a la vez. La prueba de trabajo se
  calcula fuera del lock para no congelar el nodo mientras se mina.
- **Guardado atómico** (archivo temporal + `os.replace`). Un corte de luz no deja un archivo
  a medias. Al cargar, la cadena se revalida entera: no se confía en el disco.

## Limitaciones y trabajo futuro

- **Un solo proceso.** No hay red entre nodos; el siguiente paso sería un servidor
  (`nodo.py`) y una billetera de línea de comandos (`wallet.py`).
- **Dificultad fija.** Bitcoin la ajusta para mantener ~10 minutos por bloque.
- **La marca de tiempo de un bloque se compara con el reloj local**, así que dos nodos con relojes
  distintos podrían discrepar sobre un bloque justo en el límite.
- **Si la mempool está llena**, una transacción nueva se rechaza (no se reemplaza la de
  menor comisión).

  Si alguien quiere leer el codigo esta muy comentado, recomiendo el siguiente orden:

  - Primero ejecuten demo.py
  - Despues si queiren jugar con algunos parametros pueden ir a config.py 
  - Despues para ver el modelo de datos o en otras palabras que campos contienen una transaccion y un bloque y que metodos definimos pueden ir a models.py 
  - Luego blockhain.py para entender las reglas de validación, la mempool y el minado. Es el corazón del proyecto aunque aun falta documentacion.
  - y por ultimo cripto.py es la parte fea no recomiendo leerlo sin antes repasar los otros archivos

## Referencias

- S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System", 2008. https://bitcoin.org/bitcoin.pdf
- G. Wood, "Ethereum: A Secure Decentralised Generalised Transaction Ledger" (Yellow Paper), modelo de cuentas y nonce. https://ethereum.github.io/yellowpaper/paper.pdf
- NIST, FIPS 180-4, "Secure Hash Standard" (SHA-256), 2015. https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
- S. Josefsson e I. Liusvaara, RFC 8032, "Edwards-Curve Digital Signature Algorithm (EdDSA)", 2017. https://www.rfc-editor.org/rfc/rfc8032
- B. Laurie, A. Langley y E. Kasper, RFC 6962, "Certificate Transparency" (árbol de Merkle, sección 2.1), 2013. https://www.rfc-editor.org/rfc/rfc6962
- CVE-2012-2459, vulnerabilidad del árbol de Merkle de Bitcoin. https://nvd.nist.gov/vuln/detail/CVE-2012-2459
- Documentación de Pydantic. https://docs.pydantic.dev/
- Documentación de cryptography, "Ed25519 signing". https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/
- Documentación de Python, "Common Object Structures" (`PyObject`, `ob_type`). https://docs.python.org/3/c-api/structures.html
- https://docs.python.org/3/library/hashlib.html
- https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/
- https://hackernoon.com/learn-blockchains-by-building-one-117428612f46
- https://docs.python.org/3/library/json.html
- https://privacycanada.net/hash-functions/what-are-hash-functions/
