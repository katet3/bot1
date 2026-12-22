from ..export_api import ExportAPI
from .gp_system import GPSystem


def provider(export):
    api = ExportAPI(export)
    for handler, parameters, returns in (
        (GPSystem.getCardState, (), "byte"),
        (GPSystem.getCardContentState, (), "byte"),
        (GPSystem.setCardContentState, ("byte",), "boolean"),
    ):
        api.bindStatic(
            GPSystem.class_name_, handler.__name__, parameters, returns, handler, required=False
        )
    return api
