from .model import ExportError

PRIMITIVES = {"Z": "boolean", "B": "byte", "S": "short", "I": "int"}


def className(name):
    if not all(name.split("/")) or any(char in name for char in ".;[()\0"):
        raise ExportError(f"Invalid class or package name {name!r}")
    return name.replace("/", ".")


def _readType(text, start):
    array = text.startswith("[", start)
    index = start + int(array)
    code = text[index : index + 1]
    if code in PRIMITIVES:
        name = PRIMITIVES[code]
        end = index + 1
    elif code == "L" and (end := text.find(";", index + 1)) != -1:
        name = className(text[index + 1 : end])
        end += 1
    else:
        raise ExportError(f"Invalid Java Card type at {index} in {text!r}")
    return name + "[]" if array else name, end


def fieldType(text):
    name, end = _readType(text, 0)
    if end != len(text):
        raise ExportError(f"Invalid field descriptor {text!r}")
    return name


def methodTypes(text):
    if not text.startswith("("):
        raise ExportError(f"Invalid method descriptor {text!r}")
    parameters = []
    position = 1
    while not text.startswith(")", position):
        name, position = _readType(text, position)
        parameters.append(name)
    result = text[position + 1 :]
    return tuple(parameters), "void" if result == "V" else fieldType(result)
