# Реализации Java Card API

[JavaCardRegistry](registry.py) объединяет обработчики пакетов разных версий. [profiles.py](profiles.py) определяет их набор и сохраняет старые профили. [session.py](session.py) управляет командами, [state.py](state.py) хранит состояние отдельного пути.

| Задача | Реализации |
| --- | --- |
| Установка, выбор и каналы | [Установка экземпляров](runtime/installation.py), [жизненный цикл](runtime/lifecycle.py) |
| Удаление и зависимости | [AppletEvent](runtime/deletion.py), [интерфейсы и методы платформы](platform_profile.py) |
| Параметры и память | [CardConfiguration](runtime/configuration.py), [учёт памяти](runtime/resources.py) |
| Обработка APDU | [Формат команды](runtime/transport.py), [выбор получателя](runtime/routing.py) |
| Исполнение методов | [Запуск и завершение](runtime/execution.py), [результаты и ветвление](runtime/result.py) |
| Межапплетные вызовы | [Контексты](runtime/context.py), [привязки API](runtime_profile.py) |
| Снимки карты | [Сохранение и восстановление](runtime/storage.py), [формат JSON](runtime/codec.py) |
| Классы Framework | [Applet](framework/applet.py), [AID](framework/aid.py), [APDU](framework/apdu.py) |
| Память и транзакции | [JCSystem](framework/jc_system.py), [Util](framework/util.py) |
| Проверка PIN | [PIN](framework/pin.py), [OwnerPIN](framework/owner_pin.py) |
| Иерархия и методы исключений | [java.lang](java_lang.py), [привязки Framework](exception_profile.py), [перехват](../execution/exceptions.py) |
| Ошибки и статус | [Общая модель исключений](framework/java_card_exception.py), [ISOException](framework/iso_exception.py), [CryptoException](security/crypto_exception.py) |
| Создание и хранение ключей | [KeyBuilder](security/key_builder.py), [Key](security/key.py), [SecretKey](security/secret_key.py), [AESKey](security/aes_key.py), [DESKey](security/des_key.py), [HMACKey](security/hmac_key.py) |
| Расширения Framework | [Массивы и int](extensions/util/), [числа](extensions/math/), [BER-TLV](extensions/tlv/), [UTF-8](extensions/string/) |
| Модели по EXP | [GPSystem](globalplatform/gp_system.py), [ExportAPI](export_api.py), [подключение](../../../docs/modules/api_extensions.md) |
| Компоненты ключей | [DSA](security/dsa_key.py), [Korean SEED](security/korean_seed_key.py), [регистрация](security_profile.py) |
| Пары ключей RSA | [KeyPair](security/key_pair.py), [RSAPublicKey](security/rsa_public_key.py), [RSAPrivateKey](security/rsa_private_key.py), [RSAPrivateCrtKey](security/rsa_private_crt_key.py) |
| Ключи EC и согласование ECDH | [ECKey](security/ec_key.py), [ECPublicKey](security/ec_public_key.py), [ECPrivateKey](security/ec_private_key.py), [KeyPair](security/key_pair.py), [KeyAgreement](security/key_agreement.py) |
| Шифрование | [Cipher](crypto/cipher.py), [блочные режимы](crypto/block_cipher.py), [RSA](crypto/rsa_cipher.py) |
| Подпись и проверка | [Signature](security/signature.py), [MAC](security/mac.py), [RSA](security/rsa_signature.py), [ECDSA](security/ec_signature.py), [общий контекст хеша](security/signature_digest.py) |
| Хеши, CRC и случайные байты | [MessageDigest](security/message_digest.py), [InitializedMessageDigest](security/initialized_message_digest.py), [Checksum](security/checksum.py), [RandomData](security/random_data.py) |

## Как добавить метод

1. Сверьте версию пакета, токены класса и метода, вид вызова и сигнатуру с экспортом пакета.
2. Добавьте обработчик в файл класса. Статический метод принимает `state` и аргументы, метод экземпляра — `state`, `receiver` и аргументы. Для диапазонов байтов используйте [values.py](values.py).
3. Зарегистрируйте обработчик через [ClassBindings](model.py). Общие привязки находятся в [framework_bindings.py](framework_bindings.py) и [framework_profile.py](framework_profile.py). Расширения расположены в профилях [транзакций](transaction_profile.py), [шифрования](crypto_profile.py), [подписей](signature_profile.py), [RSA](rsa_profile.py) и [EC](ec_profile.py).
4. Если добавили новую версию пакета, включите её в `builtInProviders` и проверьте, что токены не дублируются.
5. Проверьте успешный вызов, ошибку, состояние следующей APDU и независимость двух ветвей. Добавьте проверку привязки в [тесты профилей](../../../tests/angr_integration/test_api_profiles.py).

`JavaCardAPI.lookup` сверяет имя, владельца, параметры, результат и признак статического метода. При ошибке `api_binding` сравните эти поля с записью в `symbols.json` и вызовом в CAP.

[Профили и команды](../../../docs/modules/javacard_runtime.md) · [Устройство интеграции с angr](../README.md)
