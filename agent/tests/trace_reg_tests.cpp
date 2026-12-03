// agent/tests/trace_reg_tests.cpp — proc_trace M4: REG class decoder (class 5) and op names.
//
// Driver-free and GRPC-free, like trace_decode_tests.cpp: own main and CHECK macros.
// The payloads are written by Payload below, which is independent of the decoder's
// readers, so a layout error in either side shows up as a failed check.
// Run: pry_trace_reg_tests (ctest).

#include "pry_abi.h"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_decode.hpp"
#include "src/trace/trace_ops.hpp"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
#include <vector>

namespace tr = pry::trace;

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        ++g_checks;                                                                          \
        if (!(cond)) {                                                                       \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
            ++g_failures;                                                                    \
        }                                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                                       \
    do {                                                                                     \
        ++g_checks;                                                                          \
        const auto va_ = (a);                                                                \
        const auto vb_ = (b);                                                                \
        if (!(va_ == vb_)) {                                                                 \
            std::fprintf(stderr, "FAIL %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b);      \
            ++g_failures;                                                                    \
        }                                                                                    \
    } while (0)

// Little-endian writer for REG payloads, written from comm/abi/trace.h's description:
// fixed part, then three length-prefixed UTF-16LE strings, then raw preview bytes.
class Payload {
public:
    Payload& U32(uint32_t v)
    {
        for (int i = 0; i < 4; ++i) b_.push_back(static_cast<uint8_t>(v >> (8 * i)));
        return *this;
    }
    Payload& Str(const std::wstring& s)
    {
        const uint32_t bytes = static_cast<uint32_t>(s.size() * 2);
        b_.push_back(static_cast<uint8_t>(bytes));
        b_.push_back(static_cast<uint8_t>(bytes >> 8));
        for (wchar_t c : s) {
            b_.push_back(static_cast<uint8_t>(c));
            b_.push_back(static_cast<uint8_t>(static_cast<uint32_t>(c) >> 8));
        }
        return *this;
    }
    Payload& Raw(const std::vector<uint8_t>& r)
    {
        b_.insert(b_.end(), r.begin(), r.end());
        return *this;
    }
    // PRY_TRACE_REG_FIXED: DataType, DataSize, PreviewBytes, Flags, Index, DesiredAccess, Options, Reserved.
    Payload& Fixed(uint32_t type, uint32_t size, uint32_t preview, uint32_t flags = 0, uint32_t index = 0,
                   uint32_t access = 0, uint32_t options = 0)
    {
        return U32(type).U32(size).U32(preview).U32(flags).U32(index).U32(access).U32(options).U32(0);
    }
    const std::vector<uint8_t>& Bytes() const { return b_; }

private:
    std::vector<uint8_t> b_;
};

std::vector<uint8_t> Utf16Bytes(const std::wstring& s)
{
    std::vector<uint8_t> out;
    for (wchar_t c : s) {
        out.push_back(static_cast<uint8_t>(c));
        out.push_back(static_cast<uint8_t>(static_cast<uint32_t>(c) >> 8));
    }
    return out;
}

// Decodes one class-5 record with the given op and payload. Header values are fixed so
// the header copy can be checked.
tr::DecodedEvent DecodeOne(uint16_t op, const std::vector<uint8_t>& payload, tr::DecodeStatus* status = nullptr,
                           uint32_t flags = PRY_TRACE_RF_POST, int32_t nt_status = 0)
{
    tr::RecordView rec;
    rec.cls = PRY_TRC_REG;
    rec.op = op;
    rec.seq = 42;
    rec.time_100ns = 7;
    rec.pid = 1234;
    rec.tid = 5678;
    rec.session = 1;
    rec.status = nt_status;
    rec.flags = flags;
    rec.proc_create_time = 99;
    rec.payload = payload.empty() ? nullptr : payload.data();
    rec.payload_len = payload.size();
    tr::DecodedEvent ev;
    const tr::DecodeStatus st = tr::DecodeRecord(rec, &ev);
    if (status) *status = st;
    return ev;
}

bool Contains(const std::string& hay, const std::string& needle)
{
    return hay.find(needle) != std::string::npos;
}

// ------------------------------------------------------------------ op names ----

void TestOpNames()
{
    const std::pair<uint16_t, const char*> kNames[] = {
        {1, "open_key"},     {2, "create_key"},  {3, "set_value"},   {4, "delete_value"}, {5, "delete_key"},
        {6, "query_value"},  {7, "enum_key"},    {8, "enum_value"},  {9, "rename_key"},   {10, "query_key"},
        {11, "load_key"},    {12, "save_key"},   {13, "flush_key"},
    };
    for (const auto& n : kNames) {
        CHECK(tr::OpName(PRY_TRC_REG, n.first) == std::string(n.second));
        CHECK(tr::OpFromName(PRY_TRC_REG, n.second) == std::optional<uint16_t>(n.first));
    }
    // Built-in profiles (trace_profile.cpp) name these ops; their rules must keep resolving.
    for (const char* name : {"create_key", "set_value", "delete_value", "delete_key", "open_key", "query_value",
                             "query_key", "enum_key", "enum_value"}) {
        CHECK(tr::OpFromName(PRY_TRC_REG, name).has_value());
    }
    CHECK(tr::OpName(PRY_TRC_REG, 14) == std::string("op14"));
    CHECK(!tr::OpFromName(PRY_TRC_REG, "no_such_op").has_value());
}

// -------------------------------------------------------- layout and round trip ----

void TestEncodedLayout()
{
    // value_set: key \REGISTRY\MACHINE\SOFTWARE\T (28 chars), value "Run", no new name,
    // REG_SZ data "A" (UTF-16 'A' plus NUL as the input) with a 4-byte preview.
    const std::vector<uint8_t> data = {0x41, 0x00, 0x00, 0x00};
    Payload p;
    p.Fixed(1, 4, 4).Str(L"\\REGISTRY\\MACHINE\\SOFTWARE\\T").Str(L"Run").Str(L"").Raw(data);
    const std::vector<uint8_t>& b = p.Bytes();

    // 32 fixed + (2 + 56) key + (2 + 6) value + 2 new name + 4 preview = 104
    CHECK_EQ(b.size(), size_t{104});
    CHECK(b[0] == 1 && b[1] == 0 && b[2] == 0 && b[3] == 0);       // DataType
    CHECK(b[4] == 4 && b[8] == 4);                                  // DataSize, PreviewBytes
    CHECK(b[32] == 0x38 && b[33] == 0x00);                          // key prefix: 56 bytes
    CHECK(b[34] == 0x5C && b[35] == 0x00);                          // first character '\'
    CHECK(b[90] == 0x06 && b[91] == 0x00);                          // value prefix: 6 bytes
    CHECK(b[92] == 'R' && b[93] == 0 && b[94] == 'u' && b[95] == 0 && b[96] == 'n' && b[97] == 0);
    CHECK(b[98] == 0 && b[99] == 0);                                // empty new name
    CHECK(b[100] == 0x41 && b[101] == 0 && b[102] == 0 && b[103] == 0);

    tr::DecodeStatus st;
    const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_VALUE_SET, b, &st, PRY_TRACE_RF_POST, 0);
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK(!ev.unknown);
    CHECK_EQ(ev.cls, uint16_t{PRY_TRC_REG});
    CHECK_EQ(ev.op, uint16_t{PRY_TRACE_OP_REG_VALUE_SET});
    CHECK_EQ(ev.seq, uint64_t{42});
    CHECK_EQ(ev.pid, uint32_t{1234});
    CHECK_EQ(ev.tid, uint32_t{5678});
    CHECK_EQ(ev.proc_create_time, uint64_t{99});
    CHECK(ev.flags & PRY_TRACE_RF_POST);
    CHECK(ev.path == "HKLM\\SOFTWARE\\T");
    CHECK(ev.path2 == "Run");
    CHECK(ev.preview.size() == 4);
    CHECK(Contains(ev.detail_json, "\"type\":\"REG_SZ\""));
    CHECK(Contains(ev.detail_json, "\"type_code\":1"));
    CHECK(Contains(ev.detail_json, "\"size\":4"));
    CHECK(Contains(ev.detail_json, "\"preview_hex\":\"41000000\""));
    CHECK(Contains(ev.detail_json, "\"preview_text\":\"A\""));
    CHECK(Contains(ev.detail_json, "\"flags\":0"));
    CHECK(Contains(ev.detail_json, "\"data_truncated\":false"));
    CHECK(Contains(ev.detail_json, "\"data_unreadable\":false"));
    CHECK(!(ev.flags & tr::kRecTruncated));
}

void TestNtStatusAndHeaderCopied()
{
    Payload p;
    p.Fixed(0, 0, 0).Str(L"\\REGISTRY\\MACHINE\\SOFTWARE").Str(L"").Str(L"");
    tr::DecodeStatus st;
    const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_OPEN, p.Bytes(), &st, PRY_TRACE_RF_POST,
                                          static_cast<int32_t>(0xC0000022u));   // ACCESS_DENIED
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK_EQ(ev.status, static_cast<int32_t>(0xC0000022u));
    CHECK(ev.path == "HKLM\\SOFTWARE");
}

// ------------------------------------------------------------------ path table ----

void TestPathConversion()
{
    struct Case {
        std::wstring nt;
        std::string friendly;
    };
    const Case kCases[] = {
        {L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft", "HKLM\\SOFTWARE\\Microsoft"},
        {L"\\Registry\\Machine\\System", "HKLM\\System"},                  // case-insensitive
        {L"\\REGISTRY\\MACHINE", "HKLM"},
        {L"\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001\\Software", "HKU\\S-1-5-21-1-2-3-1001\\Software"},
        {L"\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001_Classes\\Foo", "HKU\\S-1-5-21-1-2-3-1001_Classes\\Foo"},
        {L"\\REGISTRY\\USER\\.DEFAULT\\Control Panel", "HKU\\.DEFAULT\\Control Panel"},
        {L"\\REGISTRY\\USER", "HKU"},
        {L"\\REGISTRY\\MACHINEX\\Foo", "\\REGISTRY\\MACHINEX\\Foo"},       // whole segment only
        {L"SOFTWARE\\Relative", "SOFTWARE\\Relative"},                    // not NT form: unchanged
    };
    for (const Case& c : kCases) {
        Payload p;
        p.Fixed(0, 0, 0).Str(c.nt).Str(L"").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_OPEN, p.Bytes());
        CHECK(ev.path == c.friendly);
        CHECK(ev.path_w == tr::WideFromUtf8(c.friendly));
    }
    // The decoder does not know the process user: a user hive stays HKU (no HKCU here).
    Payload p;
    p.Fixed(0, 0, 0).Str(L"\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001\\Software").Str(L"").Str(L"");
    CHECK(DecodeOne(PRY_TRACE_OP_REG_KEY_OPEN, p.Bytes()).path.rfind("HKU\\", 0) == 0);
}

// ------------------------------------------------------------------ value text ----

tr::DecodedEvent DecodeValueSet(uint32_t type, const std::vector<uint8_t>& raw, uint32_t size = 0)
{
    Payload p;
    p.Fixed(type, size ? size : static_cast<uint32_t>(raw.size()), static_cast<uint32_t>(raw.size()))
        .Str(L"\\REGISTRY\\MACHINE\\SOFTWARE\\T")
        .Str(L"v")
        .Str(L"")
        .Raw(raw);
    return DecodeOne(PRY_TRACE_OP_REG_VALUE_SET, p.Bytes());
}

void TestValueText()
{
    // REG_SZ with its trailing NUL
    {
        const tr::DecodedEvent ev = DecodeValueSet(1, Utf16Bytes(L"Hello\0"));
        CHECK(Contains(ev.detail_json, "\"preview_text\":\"Hello\""));
    }
    // REG_EXPAND_SZ
    {
        const tr::DecodedEvent ev = DecodeValueSet(2, Utf16Bytes(L"%SystemRoot%\0"));
        CHECK(Contains(ev.detail_json, "\"type\":\"REG_EXPAND_SZ\""));
        CHECK(Contains(ev.detail_json, "\"preview_text\":\"%SystemRoot%\""));
    }
    // REG_MULTI_SZ: NUL separates entries, a double NUL ends the list
    {
        const tr::DecodedEvent ev = DecodeValueSet(7, Utf16Bytes(std::wstring(L"a\0bc\0\0", 6)));
        CHECK(Contains(ev.detail_json, "\"preview_text\":\"a\\nbc\""));
    }
    // embedded NUL in a single string: not text
    {
        const tr::DecodedEvent ev = DecodeValueSet(1, Utf16Bytes(std::wstring(L"a\0b", 3)));
        CHECK(!Contains(ev.detail_json, "preview_text"));
    }
    // control character: not text
    {
        const tr::DecodedEvent ev = DecodeValueSet(1, Utf16Bytes(L"a\x01" L"b"));
        CHECK(!Contains(ev.detail_json, "preview_text"));
    }
    // REG_BINARY is never shown as text
    {
        const tr::DecodedEvent ev = DecodeValueSet(3, Utf16Bytes(L"Hello"));
        CHECK(!Contains(ev.detail_json, "preview_text"));
        CHECK(Contains(ev.detail_json, "\"type\":\"REG_BINARY\""));
    }
    // a surrogate pair decodes to one 4-byte UTF-8 sequence
    {
        const tr::DecodedEvent ev = DecodeValueSet(1, Utf16Bytes(std::wstring(L"\xD83D\xDE00", 2)));
        CHECK(Contains(ev.detail_json, "\xF0\x9F\x98\x80"));
    }
    // an unpaired high surrogate becomes U+FFFD
    {
        const tr::DecodedEvent ev = DecodeValueSet(1, Utf16Bytes(std::wstring(L"\xD83D", 1)));
        CHECK(Contains(ev.detail_json, "\xEF\xBF\xBD"));
    }
    // an odd trailing byte is dropped, the text before it is kept
    {
        std::vector<uint8_t> raw = Utf16Bytes(L"A");
        raw.push_back(0x42);
        const tr::DecodedEvent ev = DecodeValueSet(1, raw);
        CHECK(Contains(ev.detail_json, "\"preview_text\":\"A\""));
    }
    // unknown type codes are named by number
    {
        const tr::DecodedEvent ev = DecodeValueSet(0x1234, {0x01});
        CHECK(Contains(ev.detail_json, "\"type\":\"REG_4660\""));
    }
}

// ------------------------------------------------------------------ per-op details ----

void TestOpDetails()
{
    const std::wstring key = L"\\REGISTRY\\MACHINE\\SOFTWARE\\K";
    {
        Payload p;
        p.Fixed(0, 0, 0, 0, 0, 0x20019u).Str(key).Str(L"").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_OPEN, p.Bytes());
        CHECK(Contains(ev.detail_json, "\"desired_access\":\"0x20019\""));
        CHECK(ev.path2.empty());
    }
    {
        Payload p;
        p.Fixed(0, 0, 0, 0, 0, 0xF003Fu, 0x1u).Str(key).Str(L"").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_CREATE, p.Bytes());
        CHECK(Contains(ev.detail_json, "\"options\":1"));
    }
    {
        Payload p;
        p.Fixed(0, 0, 0, 0, 7).Str(key).Str(L"ChildName").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_ENUM, p.Bytes());
        CHECK(ev.path2 == "ChildName");
        CHECK(Contains(ev.detail_json, "\"index\":7"));
    }
    {
        Payload p;
        p.Fixed(0, 0, 0).Str(key).Str(L"Run").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_VALUE_DELETE, p.Bytes());
        CHECK(ev.path2 == "Run");
        CHECK(ev.detail_json == "{}");
    }
    {
        Payload p;
        p.Fixed(0, 0, 0).Str(key).Str(L"").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_DELETE, p.Bytes());
        CHECK(ev.path == "HKLM\\SOFTWARE\\K");
        CHECK_EQ(ev.detail_json, std::string("{}"));
    }
    {
        Payload p;
        p.Fixed(0, 0, 0).Str(key).Str(L"").Str(L"NewLeaf");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_RENAME, p.Bytes());
        CHECK(ev.path2 == "NewLeaf");
        CHECK(Contains(ev.detail_json, "\"new_name\":\"NewLeaf\""));
    }
    {
        Payload p;
        p.Fixed(0, 0, 0, 0, 0, 0, 0x4u).Str(key).Str(L"").Str(L"\\??\\C:\\hives\\x.dat");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_LOAD, p.Bytes());
        CHECK(ev.path2 == "C:\\hives\\x.dat");
        CHECK(Contains(ev.detail_json, "\"load_flags\":4"));
    }
    {
        Payload p;
        p.Fixed(0, 0, 0, 0, 0, 0, 2u).Str(key).Str(L"").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_SAVE, p.Bytes());
        CHECK(Contains(ev.detail_json, "\"format\":2"));
    }
    {
        Payload p;
        p.Fixed(0, 0, 0).Str(key).Str(L"").Str(L"");
        CHECK_EQ(DecodeOne(PRY_TRACE_OP_REG_KEY_QUERY, p.Bytes()).detail_json, std::string("{}"));
        CHECK_EQ(DecodeOne(PRY_TRACE_OP_REG_KEY_FLUSH, p.Bytes()).detail_json, std::string("{}"));
    }
    {
        Payload p;
        p.Fixed(4, 4, 4, 0, 3).Str(key).Str(L"Dword").Str(L"").U32(0x01020304u);
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_VALUE_ENUM, p.Bytes());
        CHECK(ev.path2 == "Dword");
        CHECK(Contains(ev.detail_json, "\"type\":\"REG_DWORD\""));
        CHECK(Contains(ev.detail_json, "\"index\":3"));
        CHECK(Contains(ev.detail_json, "\"preview_hex\":\"04030201\""));
    }
}

// ----------------------------------------------------- flags, truncation, malformed ----

void TestFlagsAndTruncation()
{
    // data_unreadable from the driver is reported, the preview is empty
    {
        Payload p;
        p.Fixed(1, 300, 0, PRY_TRACE_REG_F_DATA_UNREADABLE).Str(L"\\REGISTRY\\MACHINE\\X").Str(L"v").Str(L"");
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_VALUE_SET, p.Bytes());
        CHECK(Contains(ev.detail_json, "\"data_unreadable\":true"));
        CHECK(Contains(ev.detail_json, "\"data_truncated\":true"));   // size 300 > preview 0
    }
    // data larger than the preview: truncated flag and size kept
    {
        Payload p;
        p.Fixed(3, 1000, 256).Str(L"\\REGISTRY\\MACHINE\\X").Str(L"v").Str(L"").Raw(std::vector<uint8_t>(256, 0xAB));
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_VALUE_SET, p.Bytes());
        CHECK_EQ(ev.preview.size(), size_t{256});
        CHECK(Contains(ev.detail_json, "\"size\":1000"));
        CHECK(Contains(ev.detail_json, "\"data_truncated\":true"));
    }
    // a key string whose declared length runs past the payload: cut, flagged
    {
        std::vector<uint8_t> bytes = Payload().Fixed(0, 0, 0).Bytes();
        bytes.push_back(0xE8);                           // 1000 bytes declared
        bytes.push_back(0x03);
        bytes.push_back(0x41);
        bytes.push_back(0x00);
        tr::DecodeStatus st;
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_OPEN, bytes, &st);
        CHECK(st == tr::DecodeStatus::kOk);
        CHECK(ev.flags & tr::kRecTruncated);
        CHECK(ev.path == "A");
    }
    // preview bytes past the record end: the preview is shortened and flagged
    {
        std::vector<uint8_t> bytes = Payload().Fixed(3, 16, 16).Str(L"\\REGISTRY\\MACHINE\\X").Str(L"").Str(L"").Bytes();
        bytes.push_back(0x01);
        bytes.push_back(0x02);
        tr::DecodeStatus st;
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_VALUE_SET, bytes, &st);
        CHECK(st == tr::DecodeStatus::kOk);
        CHECK_EQ(ev.preview.size(), size_t{2});
        CHECK(ev.flags & tr::kRecTruncated);
    }
    // malformed: short fixed part, oversized preview claim, unknown ops
    {
        tr::DecodeStatus st;
        const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_KEY_OPEN, std::vector<uint8_t>(31, 0), &st);
        CHECK(st == tr::DecodeStatus::kMalformed);
        CHECK(ev.unknown && ev.malformed);
        CHECK(Contains(ev.detail_json, "\"reason\":\"malformed\""));
    }
    {
        Payload p;
        p.Fixed(3, 0, 257).Str(L"\\REGISTRY\\MACHINE\\X").Str(L"").Str(L"");
        tr::DecodeStatus st;
        DecodeOne(PRY_TRACE_OP_REG_VALUE_SET, p.Bytes(), &st);
        CHECK(st == tr::DecodeStatus::kMalformed);
    }
    for (uint16_t op : {uint16_t{0}, uint16_t{14}, uint16_t{200}}) {
        Payload p;
        p.Fixed(0, 0, 0).Str(L"\\REGISTRY\\MACHINE\\X").Str(L"").Str(L"");
        tr::DecodeStatus st;
        const tr::DecodedEvent ev = DecodeOne(op, p.Bytes(), &st);
        CHECK(st == tr::DecodeStatus::kUnknownOp);
        CHECK(ev.unknown);
        CHECK(Contains(ev.detail_json, "\"reason\":\"unknown_op\""));
    }
}

// Every prefix of a valid record decodes without reading past its end.
void TestPrefixRobustness()
{
    const std::vector<uint8_t> full = Payload()
                                          .Fixed(1, 4, 4)
                                          .Str(L"\\REGISTRY\\MACHINE\\SOFTWARE\\T")
                                          .Str(L"Run")
                                          .Str(L"")
                                          .Raw({0x41, 0x00, 0x00, 0x00})
                                          .Bytes();
    CHECK_EQ(full.size(), size_t{104});
    for (size_t len = 0; len <= full.size(); ++len) {
        // An exact-size copy: any read past the end is visible to a sanitizer.
        std::vector<uint8_t> prefix(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(len));
        for (uint16_t op = PRY_TRACE_OP_REG_KEY_OPEN; op <= PRY_TRACE_OP_REG_KEY_FLUSH; ++op) {
            tr::DecodeStatus st;
            const tr::DecodedEvent ev = DecodeOne(op, prefix, &st);
            if (len < 32) {
                CHECK(st == tr::DecodeStatus::kMalformed);
            } else {
                CHECK(st == tr::DecodeStatus::kOk);
            }
            CHECK(ev.preview.size() <= 256);
            CHECK(!ev.detail_json.empty());
        }
    }
}

// Random payloads for every op, plus the unknown ops: must not crash, and every
// result carries a detail object.
void TestFuzz()
{
    std::mt19937 rng(0x4E4733u);
    uint64_t ok = 0, malformed = 0, unknown = 0;
    for (int i = 0; i < 20000; ++i) {
        const uint16_t op = static_cast<uint16_t>(rng() % 17);       // 0..16: includes unknown ops
        const size_t n = rng() % 400;
        std::vector<uint8_t> bytes(n);
        for (auto& b : bytes) b = static_cast<uint8_t>(rng());
        // Make the declared preview and string prefixes plausible half of the time.
        if (n >= 32 && (rng() & 1)) {
            const uint32_t preview = rng() % 300;
            bytes[8] = static_cast<uint8_t>(preview);
            bytes[9] = static_cast<uint8_t>(preview >> 8);
            bytes[10] = 0;
            bytes[11] = 0;
        }
        tr::DecodeStatus st;
        const tr::DecodedEvent ev = DecodeOne(op, bytes, &st);
        CHECK(!ev.detail_json.empty());
        if (st == tr::DecodeStatus::kOk) ++ok;
        else if (st == tr::DecodeStatus::kMalformed) ++malformed;
        else ++unknown;
    }
    std::printf("  fuzz: %llu ok, %llu malformed, %llu unknown-op\n", static_cast<unsigned long long>(ok),
                static_cast<unsigned long long>(malformed), static_cast<unsigned long long>(unknown));
    CHECK(ok > 0 && malformed > 0 && unknown > 0);
}

void TestMaximumRecord()
{
    // The KeyPath cap counts the whole string, so the registry prefix is part of the 520.
    const std::wstring prefix = L"\\REGISTRY\\MACHINE\\";                       // 18 characters
    const std::wstring key = prefix + std::wstring(PRY_TRACE_REG_KEY_CCH - prefix.size(), L'k');
    const std::wstring value(PRY_TRACE_REG_VALUE_CCH, L'v');
    const std::wstring newname(PRY_TRACE_REG_NEWNAME_CCH, L'n');
    const std::vector<uint8_t> preview(PRY_TRACE_REG_PREVIEW, 0x5A);
    Payload p;
    p.Fixed(3, 256, 256).Str(key).Str(value).Str(newname).Raw(preview);
    CHECK_EQ(p.Bytes().size(), size_t{PRY_TRACE_REG_MAX_PAYLOAD});
    tr::DecodeStatus st;
    const tr::DecodedEvent ev = DecodeOne(PRY_TRACE_OP_REG_VALUE_SET, p.Bytes(), &st);
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK(!(ev.flags & tr::kRecTruncated));
    CHECK_EQ(ev.preview.size(), size_t{PRY_TRACE_REG_PREVIEW});
    CHECK(ev.path == "HKLM\\" + std::string(PRY_TRACE_REG_KEY_CCH - prefix.size(), 'k'));
    CHECK_EQ(ev.path2.size(), size_t{PRY_TRACE_REG_VALUE_CCH});
    CHECK(Contains(ev.detail_json, "\"size\":256"));
}

void TestDecoderRegistered()
{
    CHECK(tr::FindClassDecoder(PRY_TRC_REG) != nullptr);
}

} // namespace

int main()
{
    TestDecoderRegistered();
    TestOpNames();
    TestEncodedLayout();
    TestNtStatusAndHeaderCopied();
    TestPathConversion();
    TestValueText();
    TestOpDetails();
    TestFlagsAndTruncation();
    TestPrefixRobustness();
    TestFuzz();
    TestMaximumRecord();

    std::printf("pry_trace_reg_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
