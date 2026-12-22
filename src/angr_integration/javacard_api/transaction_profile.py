from .framework_profile import FrameworkAPI


class Framework13API(FrameworkAPI):
    version_ = "1.3"


class TransactionTestAPI(Framework13API):
    name_ = "transaction-test-fw13-subset-v1"
