import argparse
import hashlib
import json
from pathlib import Path

from src.angr_integration.javacard_api import byteValues, integer
from src.angr_integration.javacard_session import JavaCardSession
from src.paths import COMPILED_DIR, OUTPUT_DIR

CAP_PATH = COMPILED_DIR / "name1" / "name1.cap"
SYMBOLS_PATH = Path(__file__).with_name("symbols.json")

KEY = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
PLAIN = bytes.fromhex("54686520717566636b2062726f776e20666f78206a756d70")
ECB = bytes.fromhex("a826fd8ce53b855fcce21c8112256fe668d5c05dd9b6b900")
IV = bytes.fromhex("0102030405060708")


def loadName1(cap_path=CAP_PATH, symbols_path=SYMBOLS_PATH):
    from src.pipeline import buildAdaptedProgram, loadAngrProgram, loadCap, loadSymbols

    cap = loadCap(Path(cap_path))
    symbols = loadSymbols(Path(symbols_path))
    program = buildAdaptedProgram(cap, symbols)
    return loadAngrProgram(program, api_profile="name1")


def runDemo(output_root, cap_path=CAP_PATH, symbols_path=SYMBOLS_PATH):
    loaded = loadName1(cap_path, symbols_path)
    session = JavaCardSession(loaded)
    install = session.install().summary()
    scenarios = []

    def command(
        name, instruction_byte, p1=0, p2=0, data=b"", status_word=0x9000, response=None, **kwargs
    ):
        result = session.transmit(instruction_byte, p1, p2, data, **kwargs)
        if result.errored or result.active or len(result.completed) != 1:
            raise RuntimeError(f"{name}: unexpected outcome {result.summary()}")
        end = result.completed[0]
        if integer(end, end.javacard.status_, "SW", signed=False) != status_word:
            raise RuntimeError(f"{name}: wrong SW {result.summary()}")
        actual = byteValues(end, end.javacard.response_, "APDU response")
        if response is not None and actual != response:
            raise RuntimeError(f"{name}: wrong response {actual.hex()}")
        scenarios.append({"name": name, "expected_sw": f"{status_word:04X}", **result.summary()})
        return actual

    command("select", 0xA4, selecting=True)
    command("unsupported_ins", 0x7F, status_word=0x6D00)
    command("cipher_before_key", 0x22, data=bytes(8), status_word=0x6985)
    command("invalid_key_p1", 0x20, 3, data=KEY, status_word=0x6A86)
    command("wrong_key_length", 0x20, 2, data=KEY[:16], status_word=0x6700)
    command("wrong_iv_length", 0x21, data=IV[:7], status_word=0x6700)
    command("partial_receive", 0x20, 2, data=KEY, receive_length=8, status_word=0x6700)
    command("unaligned_cipher_input", 0x22, data=PLAIN[:7], status_word=0x6700)

    p1 = loaded.dependencies.claripy.BVS("name1_key_p1", 8, explicit_name=True)
    symbolic = session.run(session.prepareCommand(0x20, p1, data=KEY))
    if symbolic.errored or symbolic.active or len(symbolic.completed) != 3:
        raise RuntimeError(f"Unexpected symbolic outcomes: {symbolic.summary()}")
    symbolic_paths = []
    for end in symbolic.completed:
        status_word = integer(end, end.javacard.status_, "SW", signed=False)
        expected = {0x9000: p1 == 2, 0x6700: p1 == 1, 0x6A86: (p1 != 1) & (p1 != 2)}.get(status_word)
        if expected is None or end.solver.satisfiable(extra_constraints=[~expected]):
            raise RuntimeError("Symbolic P1 path has incorrect constraints")
        guard = loaded.dependencies.claripy.And(*end.solver.constraints)
        if session.state_.solver.satisfiable(extra_constraints=[expected, ~guard]):
            raise RuntimeError("Symbolic P1 exploration lost valid inputs")
        symbolic_paths.append(
            {
                "sw": f"{status_word:04X}",
                "p1_witness": end.solver.eval(p1),
                "constraints": [str(constraint) for constraint in end.solver.constraints],
            }
        )

    command("set_24_byte_key", 0x20, 2, data=KEY)
    command("set_iv", 0x21, data=IV)
    encrypted = command("ecb_nist_known_answer", 0x22, data=PLAIN, response=ECB)
    command("ecb_decrypt", 0x22, 1, data=encrypted, response=PLAIN)
    encrypted = command("cbc_encrypt", 0x22, 0, 1, PLAIN)
    command("cbc_decrypt", 0x22, 1, 1, encrypted, response=PLAIN)
    command("set_16_byte_key", 0x20, 1, data=KEY[:16])
    fault = session.transmit(0x22, data=PLAIN[:8])
    if fault.completed or fault.active or len(fault.errored) != 1:
        raise RuntimeError("Expected exactly one null-receiver fault")
    error = fault.errored[0].error
    if getattr(error, "code", None) != "null_reference" or error.source.cap_offset != 41:
        raise RuntimeError(f"Unexpected negative-test failure: {error}")

    result = {
        "api_profile": loaded.readiness.api_.name_,
        "cap_sha256": hashlib.sha256(Path(cap_path).read_bytes()).hexdigest(),
        "execution": "Original CAP bytecode through angr Soot with explicit Python API models",
        "native_firmware_executed": False,
        "crypto_inputs": "Concrete only; symbolic control flow is supported",
        "install": install,
        "scenarios": scenarios,
        "symbolic_p1": sorted(symbolic_paths, key=lambda path_result: path_result["sw"]),
        "expected_null_receiver_fault": fault.summary(),
        "unexpected_errors": 0,
    }
    output_root = Path(output_root)
    output_root.mkdir(parents=True, exist_ok=True)
    loaded.export(output_root / "loader")
    (output_root / "execution.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result


def main():
    parser = argparse.ArgumentParser(
        description="Execute the unchanged name1 CAP with an explicit Java Card API profile."
    )
    parser.add_argument("--cap", type=Path, default=CAP_PATH)
    parser.add_argument("--symbols", type=Path, default=SYMBOLS_PATH)
    parser.add_argument("--output-root", type=Path, default=OUTPUT_DIR / "name1_execution")
    args = parser.parse_args()
    result = runDemo(args.output_root, args.cap, args.symbols)
    print("install: OK; applet AID 11223344556600")
    print(f"APDU scenarios passed: {len(result['scenarios'])}")
    print("DES ECB known-answer and ECB/CBC round-trip: OK")
    print(f"Symbolic P1 completed paths: {len(result['symbolic_p1'])}")
    print("Expected null receiver: getDesKey, CAP offset 41")
    print(f"Report: {(args.output_root / 'execution.json').resolve()}")


if __name__ == "__main__":
    main()
