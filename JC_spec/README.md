# Спецификации Java Card

В таблице указана версия формата CAP по спецификации виртуальной машины (JCVM) каждого выпуска. Ссылка на выпуск открывает папку со всеми приложенными материалами этой версии.

| Выпуск Java Card | Формат CAP | Спецификация JCVM |
| --- | --- | --- |
| [2.1.0](jc_210/) | 2.1 | [PDF](jc_210/JCVMSpec.pdf) |
| [2.1.1](jc_211/) | 2.1 | [PDF](jc_211/JCVMSpec.pdf) |
| [2.2.2](jc_222/) | 2.2 | [PDF](jc_222/JavaCard222VMspec.pdf) |
| [3.0.1](jc_301/) | 2.2 | [PDF](jc_301/JCVMspecCLASSIC-3_0_1-RR.pdf) |
| [3.0.4](jc_304/) | 2.2 | [PDF](jc_304/JCVMspecCLASSIC-3_0_4-RR.pdf) |
| [3.0.5](jc_305/) | 2.2 | [PDF](jc_305/JCVMspecCLASSIC_3-0-5-RR.pdf) |
| [3.1.0](jc_310/) | 2.3 | [PDF](jc_310/JCVMspecCLASSIC_3-1-0-RR.pdf) |
| [3.2.0](jc_320/) | 2.3 | [PDF](jc_320/jcvm_classic/JCVMspecCLASSIC-3_2.pdf) |

Для Java Card 3.1 и 3.2 спецификация предусматривает чтение CAP 2.1–2.3. Возможности [декодера проекта](../docs/modules/cap_decompile.md) зависят и от инструкций внутри пакета.

При выборе [профиля API](../docs/modules/javacard_runtime.md) сверяйте версии импортированных пакетов в компоненте Import. Версия формата из Header для этого не подходит.
