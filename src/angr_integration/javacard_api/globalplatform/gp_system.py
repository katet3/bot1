from ..values import integer


def validApplicationState(value):
    return type(value) is int and 7 <= value <= 0x7F and value & 7 == 7


class GPSystem:
    """Состояние доступного для выбора приложения в текущем контексте."""

    class_name_ = "org.globalplatform.GPSystem"
    CARD_SECURED = 0x0F
    APPLICATION_INSTALLED = 0x03
    APPLICATION_SELECTABLE = 0x07

    @staticmethod
    def getCardState(state):
        return GPSystem.CARD_SECURED

    @staticmethod
    def getCardContentState(state):
        card = state.javacard
        if card.installing_:
            return GPSystem.APPLICATION_INSTALLED
        if card.owner_aid_ not in card.registrations_:
            return 0
        return card.application_states_.get(card.owner_aid_, GPSystem.APPLICATION_SELECTABLE)

    @staticmethod
    def setCardContentState(state, value):
        card = state.javacard
        value = integer(state, value, "application state")
        if (
            card.installing_
            or card.owner_aid_ not in card.registrations_
            or not validApplicationState(value)
        ):
            return 0
        card.application_states_[card.owner_aid_] = value
        return 1
