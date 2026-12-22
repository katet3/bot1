# Примеры запуска

[Установите зависимости](../README.md) и запускайте команды из корня проекта. Сценарии апплетов читают готовые CAP. Для запуска не нужны Java и SDK.

## Апплеты

Откройте название примера, чтобы посмотреть команду запуска и ожидаемый результат.

| Пример | Символьный запуск | Исходный код | Сборка | Исполнение |
| --- | --- | --- | --- | --- |
| [symdemo](../docs/guides/symdemo.md) | Поиск входов для трёх ветвей | [Java](source_code/symdemo/symdemo.java) | [CAP](compiled/symdemo/symdemo.cap) | [Сценарий](symbolic_execution/symdemo/run.py) · [Символы](symbolic_execution/symdemo/symbols.json) |
| [name1](symbolic_execution/name1/README.md) | Тип ключа для 24 байт данных | [Java](source_code/name1/name1.java) | [CAP](compiled/name1/name1.cap) | [Сценарий](symbolic_execution/name1/run.py) · [Символы](symbolic_execution/name1/symbols.json) |
| [jcvm_test](symbolic_execution/jcvm_test/README.md) | Число и сдвиг для результата 0x0300 | [Java](source_code/jcvm_test/JCVMTest.java) | [CAP](compiled/jcvm_test/jcvm_test.cap) | [Сценарий](symbolic_execution/jcvm_test/run.py) · [Символы](symbolic_execution/jcvm_test/symbols.json) |
| [card_test](symbolic_execution/card_test/README.md) | Прибавление к счётчику на другом канале | [Java](source_code/card_test/) | [CAP](compiled/card_test/card_test.cap) | [Сценарий](symbolic_execution/card_test/run.py) · [Символы](symbolic_execution/card_test/symbols.json) |
| [platform_test](symbolic_execution/platform_test/README.md) | Два пути при сравнении ссылок | [Java](source_code/platform_test/PlatformTest.java) | [CAP](compiled/platform_test/platform_test.cap) | [Сценарий](symbolic_execution/platform_test/run.py) · [Символы](symbolic_execution/platform_test/symbols.json) |
| [extensions_test](symbolic_execution/extensions_test/README.md) | Четыре байта для заданного ответа | [Java](source_code/extensions_test/ExtensionsTest.java) | [CAP](compiled/extensions_test/extensions_test.cap) | [Сценарий](symbolic_execution/extensions_test/run.py) · [Символы](symbolic_execution/extensions_test/symbols.json) |
| [dispatch_test](symbolic_execution/dispatch_test/README.md) | Две операции с результатом 12 | [Java](source_code/dispatch_test/DispatchTest.java) | [CAP](compiled/dispatch_test/dispatch_test.cap) | [Сценарий](symbolic_execution/dispatch_test/run.py) · [Символы](symbolic_execution/dispatch_test/symbols.json) |
| [exception_test](symbolic_execution/exception_test/README.md) | Перехват деления на ноль | [Java](source_code/exception_test/ExceptionTest.java) | [CAP](compiled/exception_test/exception_test.cap) | [Сценарий](symbolic_execution/exception_test/run.py) · [Символы](symbolic_execution/exception_test/symbols.json) |
| [transaction_test](symbolic_execution/transaction_test/README.md) | Значение последнего элемента массива | [Java](source_code/transaction_test/TransactionTest.java) | [CAP](compiled/transaction_test/transaction_test.cap) | [Сценарий](symbolic_execution/transaction_test/run.py) · [Символы](symbolic_execution/transaction_test/symbols.json) |
| [crypto_test](symbolic_execution/crypto_test/README.md) | Режим AES для двух блоков | [Java](source_code/crypto_test/CryptoTest.java) | [CAP](compiled/crypto_test/crypto_test.cap) | [Сценарий](symbolic_execution/crypto_test/run.py) · [Символы](symbolic_execution/crypto_test/symbols.json) |
| [signature_test](symbolic_execution/signature_test/README.md) | Последний байт сообщения для CRC16 | [Java](source_code/signature_test/SignatureTest.java) | [CAP](compiled/signature_test/signature_test.cap) | [Сценарий](symbolic_execution/signature_test/run.py) · [Символы](symbolic_execution/signature_test/symbols.json) |
| [rsa_test](symbolic_execution/rsa_test/README.md) | Схема проверки подписи RSA | [Java](source_code/rsa_test/RSATest.java) | [CAP](compiled/rsa_test/rsa_test.cap) | [Сценарий](symbolic_execution/rsa_test/run.py) · [Символы](symbolic_execution/rsa_test/symbols.json) |
| [ec_test](symbolic_execution/ec_test/README.md) | Режим ECDH для точки P-256 | [Java](source_code/ec_test/ECTest.java) | [CAP](compiled/ec_test/ec_test.cap) | [Сценарий](symbolic_execution/ec_test/run.py) · [Символы](symbolic_execution/ec_test/symbols.json) |

## Где используется angr

Начните с [деления на символьный байт](symbolic_execution/exception_test/run.py).

1. `claripy.BVS` задаёт неизвестный вход.
2. `card.prepareCommand` создаёт начальное состояние для команды APDU.
3. `project.factory.simgr` создаёт менеджер состояний. `run()` выполняет пути до завершения, `explore(find=...)` ищет конкретный метод в [symdemo](symbolic_execution/symdemo/run.py).
4. `state.solver` находит значения входа для каждого пути.

Результаты выводятся в консоль. `SW` обозначает статус команды. Если выведено одно значение `P1`, это пример входа для данной ветви. [Проверки результатов](../tests/angr_integration/test_symbolic_examples.py) запускаются отдельно.

## Два примера без CAP

```bash
python -m examples.symbolic_execution.branching
python -m examples.symbolic_execution.memory
```

[branching](symbolic_execution/branching.py) делит значения `short` по знаку. [memory](symbolic_execution/memory.py) читает поле объекта после записи через массив. Оба примера выводят ограничения путей и результаты −7 и 7. Построение программ на Soot вынесено в [branching.py](source_code/branching.py) и [memory.py](source_code/memory.py).

## Повторная сборка

Для [card_test](symbolic_execution/card_test/README.md) есть отдельная команда сборки с двумя параметрами `-applet`.

Для `platform_test` нужен экспорт `javacardx.apdu`, для `extensions_test` — пакетов `javacardx.framework.util`, `util.intx`, `math`, `tlv` и `string`. Путь к полному каталогу EXP можно задать переменной `JC_EXPORTS`. Для встроенной сборки экспорты расширений получены из `api_classic.jar` конвертером с `-mask -i -out EXP`. При других токенах укажите [свои EXP](../docs/modules/api_extensions.md).

Для сборки примеров из таблицы нужны Java, Java Card Classic SDK 3.0.4 и компилятор Eclipse с поддержкой Java 6. Для `dispatch_test` нужна также поддержка Java 1.3. В Bash укажите в `JC_HOME` путь к каталогу SDK, а в `ECJ_JAR` — путь к JAR-файлу компилятора. Выберите строку таблицы и подставьте значения в первые три переменные.

| package_name | class_name | package_aid |
| --- | --- | --- |
| `jcvm_test` | `JCVMTest` | `0xF0:0x4A:0x43:0x56:0x4D:0x54:0x53` |
| `platform_test` | `PlatformTest` | `0xF0:0x50:0x4C:0x41:0x54` |
| `extensions_test` | `ExtensionsTest` | `0xF0:0x45:0x58:0x54:0x53` |
| `dispatch_test` | `DispatchTest` | `0xF0:0x44:0x49:0x53:0x50:0x41:0x54` |
| `exception_test` | `ExceptionTest` | `0xF0:0x45:0x58:0x43:0x45:0x50:0x54` |
| `crypto_test` | `CryptoTest` | `0xF0:0x43:0x52:0x59:0x50:0x54:0x4F` |
| `signature_test` | `SignatureTest` | `0xF0:0x53:0x49:0x47:0x4E:0x41:0x54` |
| `rsa_test` | `RSATest` | `0xF0:0x52:0x53:0x41:0x54:0x45:0x53` |
| `ec_test` | `ECTest` | `0xF0:0x45:0x43:0x54:0x45:0x53:0x54` |

```bash
package_name=crypto_test
class_name=CryptoTest
package_aid=0xF0:0x43:0x52:0x59:0x50:0x54:0x4F
build_dir="outputs/build/$package_name"
mkdir -p "$build_dir/classes" "$build_dir/out"
java_level=-1.6
if [ "$package_name" = dispatch_test ]
then
  java_level=-1.3
fi
java -jar "$ECJ_JAR" -proc:none "$java_level" -g:none -encoding UTF-8 \
  -cp "$JC_HOME/lib/api_classic.jar" -d "$build_dir/classes" \
  "examples/source_code/$package_name/$class_name.java"
converter_options=()
if [ "$package_name" = extensions_test ] || [ "$package_name" = platform_test ]
then
  converter_options+=(-i)
fi
java -cp "$JC_HOME/lib/*" com.sun.javacard.converter.Main "${converter_options[@]}" \
  -classdir "$build_dir/classes" -exportpath "${JC_EXPORTS:-$JC_HOME/api_export_files}" \
  -d "$build_dir/out" -out CAP EXP JCA \
  -applet "$package_aid:0x01" "$package_name.$class_name" \
  "$package_name" "$package_aid" 1.0
```

Команды сохранят CAP, EXP и JCA в `$build_dir/out/$package_name/javacard/`. Дата в заголовке JCA меняется при каждой сборке. Перед запуском нового CAP проверьте [имена, токены и смещения](../docs/guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md). Имена в приложенных Java-файлах могут отличаться от имён в исходной сборке. При запуске через `main.py` достаточно `--cap`. Для `symdemo` и `transaction_test` обновите `symbols.json` рядом с `run.py`, если изменились смещения методов или полей.
