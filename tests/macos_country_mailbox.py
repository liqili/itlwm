"""Exercise the production country mailbox with sanitizers."""
from pathlib import Path
import subprocess
import tempfile
root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
start = source.index("void itlMccNoteMacOSCountry(")
end = source.index("\nstatic bool mccProbe;", start)
body = source[start:end]
with tempfile.TemporaryDirectory() as directory:
    cpp = Path(directory) / "mailbox.cpp"
    cpp.write_text("#include <cstdint>\n#include <cassert>\nstatic uint32_t mccHostCountry;\nstatic int scheduleCalls;\nstatic void itlMccScheduleApply() { ++scheduleCalls; }\n" + body + """
int main() {
    itlMccNoteMacOSCountry("IT");
    assert(mccHostCountry == 0x4954);
    assert(scheduleCalls == 1);
    itlMccNoteMacOSCountry("de");
    assert(mccHostCountry == 0x4445);
    assert(scheduleCalls == 2);
    itlMccNoteMacOSCountry(nullptr);
    assert(mccHostCountry == 0x4445);
    assert(scheduleCalls == 2);
    for (unsigned a = 0; a < 256; ++a) {
        for (unsigned b = 0; b < 256; ++b) {
            const char input[2] = {char(a), char(b)};
            const int before = scheduleCalls;
            itlMccNoteMacOSCountry(input);
            unsigned ua = (a >= 'a' && a <= 'z') ? (a - ('a' - 'A')) : a;
            unsigned ub = (b >= 'a' && b <= 'z') ? (b - ('a' - 'A')) : b;
            const bool valid = ua >= 'A' && ua <= 'Z' && ub >= 'A' && ub <= 'Z' &&
                !(ua == 'Z' && ub == 'Z') && !(ua == 'X' && ub == 'X');
            assert(mccHostCountry == (valid ? (ua << 8) | ub : 0));
            assert(scheduleCalls == before + (valid ? 1 : 0));
        }
    }
}
""")
    binary = Path(directory) / "mailbox"
    subprocess.run(["xcrun", "clang++", "-std=c++17", "-fsanitize=address,undefined",
                    str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("production mailbox: 65,536 input pairs passed")
