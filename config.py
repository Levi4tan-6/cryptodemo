"""Parámetros de CryptoDemo. Todos los nodos de una red deben usar exactamente los mismos valores."""

NOMBRE_MONEDA = "CryptoDemo"
SIMBOLO = "PYC"
ID_RED = "pycoin-devnet-1"          # va dentro de cada firma: una tx de otra red no sirve aquí

UNIDADES_POR_MONEDA = 100_000_000    # 1 PYC = 100.000.000 unidades. Todo se guarda como int, nunca float
RECOMPENSA_INICIAL = 50 * UNIDADES_POR_MONEDA
INTERVALO_HALVING = 1_000            # cada 1000 bloques la recompensa se divide entre 2
DIFICULTAD = 4                       # el hash de un bloque debe empezar con 4 ceros
COMISION_MINIMA = 1
MAX_TX_POR_BLOQUE = 10               # sin contar la coinbase
MAX_MEMPOOL = 1_000
MONTO_MAXIMO = 2**63 - 1             # tope para monto y comisión: nadie puede enviar un número absurdo
MAX_ADELANTO = 120                   # segundos que un bloque puede adelantarse a nuestro reloj

COINBASE = "COINBASE"                # "remitente" de la transacción que crea monedas nuevas
TIMESTAMP_GENESIS = 1764547200.0     # fijo, para que todos los nodos tengan el mismo bloque génesis
ARCHIVO_DATOS = "cadena.json"
