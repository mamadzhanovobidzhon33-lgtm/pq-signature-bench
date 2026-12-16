# PQ Signature Bench

[English version](README.en.md)

Насколько вырастет транзакция, похожая на биткоиновскую, если заменить подпись на постквантовую.

**Это модель размеров.** Строки ECDSA P2WPKH и Schnorr P2TR соответствуют действующим правилам. Schnorr P2MR соответствует черновику BIP-360 (не активирован). Все постквантовые строки гипотетические: опкодов для таких подписей в Bitcoin нет, а большинство их ключей и подписей не проходит лимит 520 байт на элемент стека (BIP-342).

## Запуск

Для bench.py нужен только Python 3.

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2
    python3 bench.py --depth 4      # лист на глубине 4 в дереве P2MR

## Результат: 1 вход, 2 выхода, глубина листа 0

| Scheme | vB | vs P2TR | tx/block | tx/s | block MB | <=520 B | Status |
|---|---:|---:|---:|---:|---:|---|---|
| ECDSA P2WPKH | 141 | 0.91x | 7117 | 11.86 | 1.59 | yes | consensus |
| Schnorr P2TR key path | 154 | 1.00x | 6493 | 10.82 | 1.33 | yes | consensus |
| Schnorr P2MR leaf | 164 | 1.06x | 6125 | 10.21 | 1.48 | yes | BIP-360 draft |
| FN-DSA-512 | 532 | 3.45x | 1881 | 3.13 | 3.23 | no | hypothetical, FIPS 206 not final |
| FN-DSA-1024 | 909 | 5.90x | 1100 | 1.83 | 3.55 | no | hypothetical, FIPS 206 not final |
| ML-DSA-44 | 1074 | 6.97x | 931 | 1.55 | 3.62 | no | hypothetical, FIPS 204 |
| ML-DSA-65 | 1456 | 9.45x | 686 | 1.14 | 3.71 | no | hypothetical, FIPS 204 |
| ML-DSA-87 | 1946 | 12.63x | 514 | 0.86 | 3.79 | no | hypothetical, FIPS 204 |
| SLH-DSA-128s | 2112 | 13.71x | 473 | 0.79 | 3.80 | no | hypothetical, FIPS 205 |
| SLH-DSA-128f | 4420 | 28.70x | 226 | 0.38 | 3.90 | no | hypothetical, FIPS 205 |
| Hybrid Schnorr+ML-DSA-44 | 1099 | 7.13x | 910 | 1.52 | 3.62 | no | hypothetical |

`block MB`: полный сериализованный размер транзакций в заполненном блоке, это нагрузка на сеть и диск.

## Модель

    weight = 4 * stripped_size + witness_size     (BIP-141)
    vsize  = ceil(weight / 4)

    P2WPKH:       [sig, pk]
    P2TR keypath: [sig]
    P2MR лист:    [sig, script, control]        script = push(pk) + OP_CHECKSIG*
    Гибрид:       [sig_pq, sig_schnorr, script, control]
                  script = push(pk_s) OP_CHECKSIGVERIFY push(pk_pq) OP_CHECKPQSIG*
    control = 1 + 32 * depth

`*` Гипотетические опкоды размером 1 байт.

## Размеры (байты)

| Scheme | Public key | Signature | Source |
|---|---:|---:|---|
| ML-DSA-44 / 65 / 87 | 1312 / 1952 / 2592 | 2420 / 3309 / 4627 | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) (FIPS 204) |
| SLH-DSA-128s / 128f | 32 / 32 | 7856 / 17088 | [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.txt) (FIPS 205) |
| FN-DSA-512 / 1024 | 897 / 1793 | 666 / 1280 | [Falcon padded sizes](https://pqaudit.org/algorithms/fn-dsa/), secondary source |

Тексты FIPS 204 и 205 напрямую не читались. FIPS 206 не финализирован, размеры FN-DSA могут измениться.

## Что модель не учитывает

- **SHRINCS** и другие компактные хеш-подписи. Это сейчас важный кандидат для Bitcoin: [предложение нового типа выхода (декабрь 2026)](https://cryptobriefing.com/pieter-wuille-bitcoin-quantum-resistant-signatures/). Поэтому SLH-DSA-128 здесь нельзя считать оценкой «хеш-подписей вообще».
- Уменьшенные наборы SLH-DSA из [черновика NIST SP 800-230](https://csrc.nist.gov/pubs/sp/800/230/ipd).
- Возможное изменение лимитов, скидки witness или веса блока.
- Рынок комиссий и спрос, время миграции старых UTXO, мультиподпись и пороговые схемы, агрегацию и пакетную проверку, стоимость проверки блока.
- Заголовок блока и coinbase; все транзакции в блоке одинаковые.

Размер UTXO от длины PQ-ключа не зависит: в выходе лежит 32-байтный хеш.

## Скорость (speed.py)

`cryptography==50.0.1`, 2 ядра Xeon 2,1 ГГц (виртуальная машина), медиана 5 прогонов по 2000 операций, микросекунды:

| Scheme | Signature, B | Sign, us | Verify, us | Parse+verify, us |
|---|---:|---:|---:|---:|
| ECDSA secp256k1 | 72 | 401 | 364 | 406 |
| Ed25519 | 64 | 41 | 119 | 121 |
| ML-DSA-44 | 2420 | 616 | 124 | 139 |
| ML-DSA-65 | 3309 | 1032 | 205 | 207 |
| ML-DSA-87 | 4627 | 1184 | 292 | 311 |

`Parse+verify` разбирает публичный ключ из байтов на каждой проверке. ECDSA здесь считает OpenSSL, а не libsecp256k1, поэтому эти числа **ничего не говорят о скорости относительно Bitcoin Core**. Schnorr, SLH-DSA и FN-DSA не измерены.

    pip install cryptography==50.0.1
    python3 speed.py

## Ссылки

- [BIP-360](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0360.mediawiki), [BIP-342](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0342.mediawiki)

## Лицензия

MIT, см. файл LICENSE.
