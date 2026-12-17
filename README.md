# PQ Signature Bench

[English version](README.en.md)

Исследовательская модель стоимости witness и размера Bitcoin-like транзакций при сравнении ECDSA/Schnorr и постквантовых подписей.

Модель строит синтетические байты транзакции и считает BIP141 weight/vsize. Это **не Bitcoin Core, не BIP и не реализация консенсуса**. PQ и hybrid-сценарии — гипотетические layouts для будущих правил.

## Запуск

Для size-модели нужны только Python 3 и стандартная библиотека:

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2
    python3 bench.py --depth 4      # глубина листа для PQ и гибридных строк
    python3 -m unittest discover -s tests -v

Для speed benchmark:

    python3 -m pip install -r requirements-speed.txt
    python3 speed.py --n 200

Опционально SLH-DSA и Falcon через liboqs:

    python3 -m pip install -r requirements-speed-oqs.txt
    python3 speed.py --n 100 --include-oqs

## Что сравнивается

- ECDSA P2WPKH — контрольный размерный сценарий.
- Schnorr Taproot key path.
- Schnorr Taproot script path.
- Schnorr P2MR script path, depth 0 и depth 1.
- ML-DSA-44/65/87 P2MR.
- SLH-DSA-SHA2-128s/128f P2MR.
- Falcon-512 / FN-DSA-512 padded reference.
- Hybrid Schnorr + ML-DSA-44 P2MR.
- SHRINCS (черновик): stateful и stateless.

## Критические ограничения модели

- Weight: `3 * stripped_size + total_size`; vsize: `(weight + 3) // 4`.
- Учитываются SegWit marker/flag и все CompactSize prefixes.
- P2MR control block имеет размер `1 + 32*m`; low bit контрольного байта должен быть 1. В синтетическом fixture используется `0xc1`.
- P2MR depth-zero зависит от версии draft BIP-360: в 0.13.0 leaf script снова исполняется. P2MR пока не активирован в Bitcoin consensus.
- ML-DSA/SLH-DSA элементы превышают обычный 520-byte tapscript stack-element limit. Для PQ-spend потребуется специально определённое soft-fork правило; текущая модель лишь помечает это нарушение.
- Публичные ключи лежат внутри leaf script, поэтому выход их фиксирует. PQ opcode (1 байт) гипотетический.
- SHRINCS stateful безопасна, только если подписант никогда не использует один лист дважды. Строка «first signature» это лучший случай: каждый следующий уровень листа добавляет 16 байт.
- Каждый input повторяет один шаблон, каждый output — один шаблон. Нет смешанных input типов, annex, выполнения скрипта, проверки подписей или CPU/DoS модели.
- tx/block и tx/s — только верхняя арифметическая оценка по размеру, не прогноз пропускной способности сети.

CI сверяет синтетические транзакции с Bitcoin Core 32.1 и проверяет две подтверждённые mainnet-транзакции (P2WPKH и Taproot key-path) на уровне raw parsing, size metadata и шаблона scriptPubKey у потраченного prevout. Это не проверка UTXO, скриптов, подписей или консенсуса. Mainnet check использует публичный mempool.space API.

## Размеры ключей и подписей

| Схема | Публичный ключ, Б | Подпись, Б |
|---|---:|---:|
| ML-DSA-44 | 1312 | 2420 |
| ML-DSA-65 | 1952 | 3309 |
| ML-DSA-87 | 2592 | 4627 |
| SLH-DSA-SHA2-128s | 32 | 7856 |
| SLH-DSA-SHA2-128f | 32 | 17088 |
| Falcon-512 / FN-DSA-512 padded reference | 897 | 666 |
| SHRINCS stateful | 48 | 548–4615 |
| SHRINCS stateless | 48 | 5777 |

SHRINCS взята из [черновика v0.2.0](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md), а формат траты из черновика [CHECKSIGMUX](https://github.com/pqc-workgroup/CHECKSIGMUX) (leaf version 0xc2): ключ в script это 1 байт флага и 48 байт, к подписи добавляется 1 байт sighash. Флаг для SHRINCS пока не назначен. Размеры взяты из констант черновика и не проверены запуском эталонной реализации; скорость не измерялась.

ML-DSA размеры приведены по FIPS 204, SLH-DSA — по FIPS 205. Falcon/FN-DSA значения — padded reference; FIPS 206 не является финальным стандартом.

## Speed benchmark

`speed.py` использует BIP-340 через coincurve/libsecp256k1 как Bitcoin-relevant baseline, cryptography для ML-DSA и опциональный liboqs-python 0.17.0 для SLH-DSA/Falcon-padded-512, если алгоритмы включены в локальную сборку. Это microbenchmark криптографических примитивов, не измерение Bitcoin Core node validation. Библиотека и backend выводятся рядом с результатами.

Подробный code review, приоритеты, формулы и дальнейший roadmap: [CODE_REVIEW.md](CODE_REVIEW.md) и [TRANSACTION_MODEL_V2.md](TRANSACTION_MODEL_V2.md).

## Замер на C (liboqs и libsecp256k1)

`liboqs_speed.c` измеряет постквантовые схемы через liboqs 0.17.0, а ECDSA и Schnorr BIP-340 через libsecp256k1 v0.8.0, которую использует Bitcoin Core. Нужны gcc, cmake, git:

    ./build_oqs.sh
    ./liboqs_speed --ms 500

Машина: виртуальная, 2 ядра Xeon 2,30 ГГц, gcc 13.3.0 -O2, замер на одном ядре, микросекунды:

| Scheme | Public key, B | Signature, B | Verify median, us | Verify p95, us | Sign median, us | Sign p95, us |
|---|---:|---:|---:|---:|---:|---:|
| ECDSA secp256k1 (libsecp256k1) | 33 | 64 | 27.8 | 47.9 | 32 | 34 |
| Schnorr BIP-340 (libsecp256k1) | 32 | 64 | 27.9 | 48.2 | 13 | 25 |
| ML-DSA-44 | 1312 | 2420 | 14.5 | 24.1 | 40 | 111 |
| ML-DSA-65 | 1952 | 3309 | 23.2 | 27.9 | 66 | 185 |
| ML-DSA-87 | 2592 | 4627 | 34.4 | 45.4 | 79 | 194 |
| Falcon-512 | 897 | 656 | 30.3 | 43.6 | 168 | 187 |
| Falcon-padded-512 | 897 | 666 | 29.8 | 30.9 | 170 | 189 |
| SLH_DSA_PURE_SHA2_128S | 32 | 7856 | 402.5 | 433.6 | 439711 | 447727 |
| SLH_DSA_PURE_SHA2_128F | 32 | 17088 | 1310.1 | 1664.6 | 21027 | 21448 |
| SLH_DSA_PURE_SHAKE_128S | 32 | 7856 | 668.9 | 689.3 | 700044 | 809445 |
| SLH_DSA_PURE_SHAKE_128F | 32 | 17088 | 1931.7 | 1975.2 | 35144 | 53924 |

- ML-DSA-44 проверяется примерно вдвое быстрее Schnorr, ML-DSA-87 медленнее на 6–23% в зависимости от машины (замер выше и CI на Xeon 8370C, gcc 15.2).
- SLH-DSA проверяется за 0,4–1,9 мс, а подписывает вариант `s` сотни миллисекунд.
- Проверка всех подписей блока из транзакций «1 вход, 2 выхода» на одном ядре (оценка: число транзакций из `bench.py` × медиана): Schnorr 181 мс, ML-DSA-44 13 мс, Falcon padded 56 мс, SLH-DSA-SHA2-128f 296 мс. Это не модель валидации узла.
- Для ECDSA и Schnorr измерены разбор ключа и проверка; liboqs принимает ключ в виде байтов при каждом вызове. Пакетная проверка не используется.
- p95 на общей виртуальной машине шумит; сравнивайте медианы. Числа нельзя сопоставлять напрямую с `speed.py` (Python).

## Лицензия

MIT, см. файл LICENSE.
