# Символьный делитель

```bash
python -m examples.symbolic_execution.exception_test.run
```

Команда `10` делит 5 на символьный байт `P1`. При `00` апплет перехватывает `ArithmeticException` и возвращает `6A86`. Для `01..FF` команда завершается со статусом `9000`.

[Сценарий](run.py) · [Исходный код](../../source_code/exception_test/) · [Тесты](../../../tests/angr_integration/test_exceptions.py) · [Все примеры](../../README.md)

<details>
<summary>Команды апплета</summary>

| INS | P1 | Что проверяет команда | Ответ | Статус |
| --- | --- | --- | --- | --- |
| `10` | `00` | Деление на ноль во вложенном методе | — | `6A86` |
| `10` | `02` | Целочисленное деление 5 на 2 | `02` | `9000` |
| `11` | `00` | Перехват `ISOException` через `CardRuntimeException` и прибавление 1 к причине | — | `6A81` |
| `12` | `00` | Повторный `athrow` исходного объекта | — | `6A80` |
| `13` | `00` | Перехват `TransactionException` и явный откат | `01` | `9000` |
| `14` | `00` | Перехват собственного `AppletException` через `RuntimeException` | — | `9000` |
| `15` | `00` | Перехват `NullPointerException` после `throw null` | — | `9000` |

</details>
