# Схемы проекта

Стрелки показывают передачу данных и вызовы. Голубым отмечены классы проекта, зелёным — библиотеки, жёлтым — таблицы символов и модели API, серым — результат проверки.

## От CAP до angr

![Путь метода через граф и промежуточные представления](pipeline_classes.png)

[Этапы преобразования](../PROJECT.md) · [Исходник DOT](pipeline_classes.dot)

## Состояние одного пути

![Связи сессии, проекта angr, движка, памяти и решателя](angr_runtime.png)

[Исполнение в angr](../modules/angr_integration.md) · [Исходник DOT](angr_runtime.dot)

## Выбор обработчика вызова

![Переход к телу метода CAP или к модели Java Card API](call_dispatch.png)

[Модели API](../../src/angr_integration/javacard_api/README.md) · [Исходник DOT](call_dispatch.dot)

## Обновление схем

Измените нужный DOT и выполните из корня проекта команду ниже. Для [скрипта](render.py) нужен Graphviz с `dot` в `PATH`. Он перезапишет все три PNG.

```bash
python docs/diagrams/render.py
```
