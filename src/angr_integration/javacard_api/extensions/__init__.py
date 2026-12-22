from src.export_parser import loadExports


def extensionProviders(exports):
    from .. import globalplatform
    from .math import bindings as numbers
    from .string import bindings as strings
    from .tlv import bindings as tlv
    from .util import bindings as arrays
    from .util import int_bindings as integers

    packages = {export.package.key: export for export in loadExports(exports)}
    for module in (arrays, integers, numbers, tlv, strings):
        provider = module.provider()
        if module.PACKAGE in packages:
            provider.applyExport(packages[module.PACKAGE])
        yield provider
    for export in packages.values():
        if any(cls.name == globalplatform.GPSystem.class_name_ for cls in export.classes):
            yield globalplatform.provider(export)
