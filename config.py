"""Parámetros de CryptoDemo. Todos los nodos de una red deben usar exactamente los mismos valores."""

UNIDADES_POR_MONEDA = 100_000_000    # 1 PYC = 100.000.000 unidades. Todo se guarda como int, nunca float
RECOMPENSA = 50 * UNIDADES_POR_MONEDA
DIFICULTAD = 4                       # el hash de un bloque debe empezar con 4 ceros
MAX_TX_POR_BLOQUE = 10               # sin contar la coinbase

COINBASE = "COINBASE"                # "remitente" de la transacción que crea monedas nuevas
