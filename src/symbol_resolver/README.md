# Разрешение символов CAP

```python
from src.paths import DEFAULT_CAP
from src.pipeline import loadCap
from src.symbol_resolver import resolveSymbols

symbols = resolveSymbols(loadCap(DEFAULT_CAP))
print(symbols.package)
print(symbols.interface_signatures)
```

Для серии файлов создайте `resolver = SymbolResolver(exports=paths)` и вызывайте `resolver.resolve(cap)`. Каталог читается один раз. Каждый CAP получает отдельную таблицу.

| Источник | Что определяет |
| --- | --- |
| CAP | AID, версии, порядок импортов, типы и смещения, `install` и конструкторы |
| [Реестр API](../angr_integration/javacard_api/registry.py) | Имена и сигнатуры обработчиков и методов, реализуемых в CAP |
| [Экспорты](../export_parser/README.md) | Публичные классы, поля, методы и интерфейсы указанной версии |
| `overrides` | Имена внутренних объектов и недостающие объявления из JSON, словаря или `SymbolTable` |

[Каталог](catalog.py) сопоставляет AID, версию, токен класса, вид ссылки и токен члена. [Объявления CAP](declarations.py) определяют `process(APDU)` по предку Applet, токену и сигнатуре. Для закрытых методов без имён используется `method_<смещение>`.

[Резолвер](resolver.py) проверяет `invokeinterface` до построения JCVM IR. Количество слотов служит проверкой готовой сигнатуры. Если тип неизвестен, добавьте соответствующий EXP или [уточнение в JSON](../../docs/guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md).

[Проверка покрытия](coverage.py) работает до разрешения символов. Вызов `auditCaps(paths, exports=exports)` возвращает словарь с местами пропущенных вызовов и ошибками чтения. [Команды и поля отчёта](../../docs/modules/api_extensions.md).

[Формат таблицы](config.py) · [Тесты](../../tests/symbol_resolver/)
