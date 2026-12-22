# jcvm_ir

[Адаптер CAP](adapter.py) создаёт `MethodInput`. [ReferenceResolver](resolver.py) связывает обращения к полям и методам с типами и сигнатурами.

При добавлении инструкции задайте операцию в [model.py](model.py), разбор и эффект на стек в [lowering.py](lowering.py). В [builder.py](builder.py) проверьте границы, переходы и совместимость стека при слиянии ветвей.

Для методов с `jsr` и `ret` [subroutines.py](subroutines.py) разделяет места вызова перед проверкой стека.

Общие правила `pop`, `dup` и `swap_x` находятся в [stack.py](stack.py). В [local_slots.py](local_slots.py) собраны правила записи и слияния локальных переменных для Stackless IR и Soot IR. Значение `int` занимает два слота.

[Правила JCVM IR](../../docs/modules/jcvm_ir.md) · [Проверка преобразования CAP](../../tests/cap_decompile/test_model_conversion.py)
