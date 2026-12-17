from dataclasses import dataclass
from typing import TYPE_CHECKING

from src.cap_decompile.components.applet import AppletComponent
from src.cap_decompile.components.class_component import ClassComponent
from src.cap_decompile.components.constant_pool import ConstantPoolComponent
from src.cap_decompile.components.descriptor import DescriptorComponent
from src.cap_decompile.components.directory import DirectoryComponent
from src.cap_decompile.components.header import HeaderComponent
from src.cap_decompile.components.import_component import ImportComponent
from src.cap_decompile.components.method_component import MethodComponent
from src.cap_decompile.components.reference_location import ReferenceLocationComponent
from src.cap_decompile.components.static_field import StaticFieldComponent

if TYPE_CHECKING:
    from src.jcvm_ir.adapter import MethodInput


@dataclass
class CAPFile:
    header: HeaderComponent
    directory: DirectoryComponent
    applet: AppletComponent | None
    import_component: ImportComponent
    constant_pool: ConstantPoolComponent
    class_component: ClassComponent
    method_component: MethodComponent
    static_field: StaticFieldComponent
    reference_location: ReferenceLocationComponent
    descriptor: DescriptorComponent

    def validate(self):
        if self.directory.component_sizes[0] != self.header.size:
            raise ValueError("Header size mismatch with Directory")
        if bool(self.header.flags & 0x04) != (self.applet is not None):
            raise ValueError("Header applet flag disagrees with Applet component")
        applet_size = self.applet.size if self.applet else 0
        applet_count = self.applet.count if self.applet else 0
        if (
            self.directory.component_sizes[2] != applet_size
            or self.directory.applet_count != applet_count
        ):
            raise ValueError("Directory disagrees with Applet component")

    def link(self):
        self.method_component.linkWithDescriptor(self.descriptor)

    def toModel(self) -> list["MethodInput"]:
        """Вернуть методы с типизированными сигнатурами и локальными смещениями обработчиков."""
        from src.jcvm_ir.adapter import methodsFromCap

        return methodsFromCap(self)


class CAPFileBuilder:
    @staticmethod
    def build(container) -> CAPFile:
        header = HeaderComponent.parseFromBytes(container.getComponent("Header.cap"))

        def parseComponent(name, component_type):
            return component_type.parseFromBytes(container.getComponent(name), header.cap_version)

        applet_data = container.getOptionalComponent("Applet.cap")
        cap_file = CAPFile(
            header=header,
            directory=parseComponent("Directory.cap", DirectoryComponent),
            applet=AppletComponent.parseFromBytes(applet_data, header.cap_version)
            if applet_data is not None
            else None,
            import_component=parseComponent("Import.cap", ImportComponent),
            constant_pool=parseComponent("ConstantPool.cap", ConstantPoolComponent),
            class_component=parseComponent("Class.cap", ClassComponent),
            method_component=parseComponent("Method.cap", MethodComponent),
            static_field=parseComponent("StaticField.cap", StaticFieldComponent),
            reference_location=parseComponent("RefLocation.cap", ReferenceLocationComponent),
            descriptor=parseComponent("Descriptor.cap", DescriptorComponent),
        )
        cap_file.validate()
        cap_file.link()
        return cap_file
