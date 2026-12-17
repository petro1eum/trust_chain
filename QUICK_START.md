# TrustChain за один пример

Один процесс подписывает результат инструмента. Другой проверяет его без доступа к исходному приложению и закрытому ключу. Нужны Python 3.10 или новее и пустой каталог. База данных, учётная запись и ключ модели для примера не требуются.

[English](docs/wiki/Getting-Started.md) · [Справочник API](docs/wiki/API-Reference.md) · [Примеры](docs/wiki/Examples.md)

## Установите TrustChain

В macOS или Linux выполните

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "trustchain==3.3.0"
python -m pip check
```

## Создайте квитанцию

Сохраните код в `issue.py`. В трёх коробках по восемь единиц. Функция вернёт 24. Программа запишет подписанный ответ в `packing.tcreceipt` и выведет открытый ключ.

```python
from trustchain import TrustChain, TrustChainConfig, build_receipt

tc = TrustChain(TrustChainConfig(chain_storage="memory"))

@tc.tool("pack")
def pack(boxes: int, size: int) -> dict:
    return {"units": boxes * size}

answer = pack(3, 8)
key = tc.export_public_key()
build_receipt(answer, key).save("packing.tcreceipt")
print(key)
```

## Проверьте результат

Сохраните код в `review.py`. В этом упражнении обе программы запускаете вы. В реальной работе открытый ключ ожидаемого отправителя нужно заранее получить из независимого доверенного источника. Если взять его только из проверяемого файла, подмену файла целиком вместе с ключом можно пропустить.

```python
from pathlib import Path
from trustchain import verify_receipt

pin = Path("producer.pub").read_text().strip()
if not pin:
    raise SystemExit("Missing trusted public key")

report = verify_receipt("packing.tcreceipt", expected_public_key_b64=pin)
if not report.valid:
    raise SystemExit(report.errors)
print(report.valid, report.signature_ok)
```

Запустите программы и проверьте ту же квитанцию через CLI.

```bash
python issue.py > producer.pub
python review.py
pin="$(cat producer.pub)"
test -n "$pin" && tc receipt verify packing.tcreceipt --pin "$pin" --json
```

Ожидаемый вывод Python — `True True`. В JSON у `valid` и `signature_ok` будет значение `true`. Значение `null` у `identity_ok` и `witnesses_ok` означает, что пример не содержит сертификатов и свидетельств.

Запустите `python review.py` ещё раз. Результат сохранится. Если изменить в копии квитанции `envelope.data.units` с 24 на 25, проверка подписи завершится ошибкой. [Примеры подмены значения и несовпадения ключа](docs/wiki/Examples.md).

## Работа с файлами

`tc receipt show` показывает содержимое квитанции. Сначала проверьте подпись и ожидаемый ключ по инструкции выше. При необходимости создайте отдельный файл для обмена с другой системой.

```bash
tc receipt show packing.tcreceipt
tc standards export packing.tcreceipt --format scitt -o packing.air.json
```

Сохраните исходную квитанцию. Для выгрузки журнала в формате `jsonl.gz` предназначена отдельная утилита `tc-verify`. Её параметры доступны через `tc-verify --help`.

## Что учитывать в проекте

- `issue.py` при каждом запуске создаёт новый ключ и перезаписывает пример. Сохраняйте открытые ключи для проверки прошлых квитанций. Закрытые ключи держите отдельно от результатов.
- `tc.verify(answer)` проверяет свежий ответ и по умолчанию учитывает одноразовый идентификатор. Повторный вызов может вызвать `NonceReplayError`. Для повторного просмотра используйте `verify_receipt`.
- `chain_storage="memory"` хранит историю только в текущем процессе. Для постоянного журнала настройте [PostgreSQL](docs/wiki/Architecture.md). Одна сохранённая квитанция не заменяет весь журнал.
- Квитанция содержит читаемые данные. Проверьте их перед передачей. Подпись позволяет обнаружить изменение подписанных полей. Правильность исходных данных и результата проверяют отдельно.

[Формат квитанции](docs/RECEIPTS.md) · [Журнал, ветки и откаты](docs/TRUSTCHAIN_CONTEXT_LAYER.md) · [Сертификаты](docs/TOOL_PKI.md) · [Форматы обмена](docs/STANDARDS.md) · [Руководство](GUIDE_RU.md)

Для работы с требованиями и проверками агента используйте [APatch Core](https://github.com/petro1eum/apatch-oss/blob/main/docs/core-quickstart-ru.md). Для согласования плана, проверки изменений и отправки файлов заказчику есть [APatch Studio](https://github.com/petro1eum/apatch-studio-oss/blob/main/docs/START-RU.md).
