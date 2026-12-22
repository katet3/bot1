# Чтение EXP

[loadExport](parser.py) читает один файл. `parseExport(data)` принимает байты, `loadExports(paths)` — файлы или каталоги SDK. Поиск в каталогах рекурсивный.

```python
from src.export_parser import loadExport

export = loadExport("examples/compiled/ec_test/ec_test.exp")
print(export.package.key)
for cls in export.classes:
    for method in cls.methods:
        print(cls.name, method.token, method.name, method.parameters, method.returns)
```

Версия формата EXP и версия пакета независимы. Парсер читает EXP 2.1, 2.2 и 2.3. Пустой список классов допустим для апплета. Для вызовов внешней библиотеки передайте её EXP.

[Модель данных](model.py) хранит классы, предков, интерфейсы, поля, константы и методы. [Разбор типов](descriptors.py) переводит дескрипторы Java в имена типов. При ошибке чтения `ExportError` указывает файл и смещение.

[Разрешение символов](../symbol_resolver/README.md) · [Тесты](../../tests/export_parser/)
