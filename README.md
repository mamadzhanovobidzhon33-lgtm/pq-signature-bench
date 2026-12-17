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

## Критические ограничения модели

- Weight: `3 * stripped_size + total_size`; vsize: `(weight + 3) // 4`.
- Учитываются SegWit marker/flag и все CompactSize prefixes.
- P2MR control block имеет размер `1 + 32*m`; low bit контрольного байта должен быть 1. В синтетическом fixture используется `0xc1`.
- P2MR depth-zero зависит от версии draft BIP-360: в 0.13.0 leaf script снова исполняется. P2MR пока не активирован в Bitcoin consensus.
- ML-DSA/SLH-DSA элементы превышают обычный 520-byte tapscript stack-element limit. Для PQ-spend потребуется специально определённое soft-fork правило; текущая модель лишь помечает это нарушение.
- Публичные ключи лежат внутри leaf script, поэтому выход их фиксирует. PQ opcode (1 байт) гипотетический.
- Не моделируются SHRINCS и другие компактные хеш-подписи, поэтому SLH-DSA здесь не оценка «хеш-подписей вообще».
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

ML-DSA размеры приведены по FIPS 204, SLH-DSA — по FIPS 205. Falcon/FN-DSA значения — padded reference; FIPS 206 не является финальным стандартом.

## Speed benchmark

`speed.py` использует BIP-340 через coincurve/libsecp256k1 как Bitcoin-relevant baseline, cryptography для ML-DSA и опциональный liboqs-python 0.17.0 для SLH-DSA/Falcon-padded-512, если алгоритмы включены в локальную сборку. Это microbenchmark криптографических примитивов, не измерение Bitcoin Core node validation. Библиотека и backend выводятся рядом с результатами.

Подробный code review, приоритеты, формулы и дальнейший roadmap: [CODE_REVIEW.md](CODE_REVIEW.md) и [TRANSACTION_MODEL_V2.md](TRANSACTION_MODEL_V2.md).

## Лицензия

MIT, см. файл LICENSE.
