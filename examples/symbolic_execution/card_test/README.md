# Вызов сервера через Shareable

```bash
python -m examples.symbolic_execution.card_test.run
```

На канале 0 сервер хранит счётчик со значением 10. На канале 5 клиент передаёт серверу символьное слагаемое `P1` через `Shareable`. Команда `21` возвращает `000A` при `P1=00` и `FFFE` при `P1=80` после перехвата исключения.

[Сценарий](run.py) · [Исходный код](../../source_code/card_test/) · [Тесты](../../../tests/angr_integration/test_card_runtime.py) · [Все примеры](../../README.md)

<details>
<summary>Команды апплета</summary>

| Канал | INS | Данные и результат |
| --- | --- | --- |
| 0 и 5 | `10` | Число выборов и снятий, назначенный канал, канал CLA и временный счётчик |
| 0 и 5 | `11` | AID текущего экземпляра |
| 0 | `20` | Текущее значение счётчика в двух байтах |
| 5 | `21` | При `P2=01` сервер прибавляет знаковый `P1`. Для отрицательного значения клиент перехватывает исключение и возвращает `FFFE`. |
| 5 | `22` | При `P2=01` возвращает `0001`, если предыдущий контекст принадлежит клиенту, иначе `0000` |
| 5 | `23` | При `P2=01` сервер читает байт массива клиента. При изоляции клиент ловит `SecurityException` и возвращает `1234`. |
| 5 | `30` | Возвращает полученные данные. Буфер примера вмещает до 600 байт. |

</details>

## Повторная сборка

Задайте `JC_HOME` для Java Card Classic SDK 3.0.4 с экспортом `javacardx.apdu` и `ECJ_JAR` для компилятора Eclipse с поддержкой Java 6.

```bash
build_dir=outputs/build/card_test
mkdir -p "$build_dir/classes" "$build_dir/out"
java -jar "$ECJ_JAR" -proc:none -1.6 -g:none -encoding UTF-8 \
    -cp "$JC_HOME/lib/api_classic.jar" -d "$build_dir/classes" \
    examples/source_code/card_test/*.java
aid=0xF0:0x43:0x41:0x52:0x44
java -cp "$JC_HOME/lib/*" com.sun.javacard.converter.Main \
    -classdir "$build_dir/classes" -exportpath "$JC_HOME/api_export_files" \
    -d "$build_dir/out" -out CAP EXP JCA \
    -applet "$aid:0x01" card_test.CounterApplet \
    -applet "$aid:0x02" card_test.ClientApplet card_test "$aid" 1.0
```

Конвертер запишет файлы в `outputs/build/card_test/out/card_test/javacard`. Если изменились смещения методов, обновите [имена](symbols.json). Сценарий использует автоматическое разрешение символов.
