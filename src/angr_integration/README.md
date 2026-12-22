# angr_integration

Для внешних скриптов используйте публичные импорты.

```python
from src.angr_integration import AngrLoader, LoadedProgram, SymbolicArgument
from src.angr_integration.javacard_api import JavaCardSession
```

| Что меняете | Где искать |
| --- | --- |
| Создание проекта, адреса и проверка готовности | [loader.py](loading/loader.py), [index.py](loading/index.py), [readiness.py](loading/readiness.py), [expressions.py](loading/expressions.py) |
| Аргументы, выбор метода и выполнение | [state.py](execution/state.py), [calls.py](execution/calls.py), [runtime.py](execution/runtime.py), [semantics.py](execution/semantics.py) |
| `athrow`, выбор обработчика и раскрутка стека | [exceptions.py](execution/exceptions.py), [index.py](loading/index.py) |
| Инициализация классов | [initialization.py](loading/initialization.py), [runtime.py](execution/runtime.py) |
| Типы, поля и массивы | [schema.py](memory/schema.py), [heap.py](memory/heap.py) |
| Поведение карты и внешние вызовы | [Классы и профили Java Card API](javacard_api/README.md) |

Для новой операции обновите проверку готовности и реализацию в движке. В тесте проверьте результат и причину остановки при неподдержанном входе.

[Работа с LoadedProgram](../../docs/modules/angr_integration.md) · [Тесты](../../tests/angr_integration/)
