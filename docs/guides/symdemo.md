# Поиск входов для заданного метода

Запустите [symdemo](../../examples/symbolic_execution/symdemo/run.py) из корня проекта.

```bash
python -m examples.symbolic_execution.symdemo.run
```

`findTarget` передаёт символьные байты в `prepareCommand`. Затем `manager.explore(find=...)` ищет состояние, в котором имя текущего метода совпадает с заданным. Имена методов берутся из [symbols.json](../../examples/symbolic_execution/symdemo/symbols.json).

| INS | Целевой метод | Результат |
| --- | --- | --- |
| `10` | `targetRare` | Восемь входов по 8 байт, среди них `21 bb e3 4c 97 66 d0 0d` |
| `20` | `targetOverflow` | Значения от 2768 до 10000 включительно |
| `30` | `targetImpossible` | 0 найденных состояний |

Для каждого состояния из `manager.found` решатель перечисляет входы через `eval_upto` или вычисляет границы через `min` и `max`. Чтобы изменить цель, замените имя метода в вызове `findTarget`.

[Исходный код](../../examples/source_code/symdemo/symdemo.java) · [Тесты](../../tests/angr_integration/test_symdemo.py) · [Все примеры](../../examples/README.md)
