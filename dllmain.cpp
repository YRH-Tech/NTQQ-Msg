// QQ 9.9.38-55723

#include "pch.h"
#include <cstdint>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <string>
#include <algorithm>
#include "MinHook.h"

namespace {

constexpr uintptr_t kOnRecvMsgBodyRva = 0x25116F9;   // 只适用这个版本
constexpr const wchar_t* kExpectedVersion = L"9.9.38-55723";
constexpr size_t kMaxPrintMessages = 8;
constexpr size_t kMaxPrintElements = 12;
constexpr size_t kMaxStringBytes = 4096;

// 函数开头 验证有没有更新
const uint8_t kPrologue[16] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41,
    0x54, 0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x68
};

constexpr wchar_t kRule[] = L"================================================================================";

using OnRecvMsgBodyFn = void (__fastcall*)(void* closure);
OnRecvMsgBodyFn g_original = nullptr;
void* g_target = nullptr;

CRITICAL_SECTION g_outLock;
HANDLE g_consoleOut = INVALID_HANDLE_VALUE;
thread_local bool t_inHook = false;
volatile LONG g_hitCounter = 0;

// 指针可能已经失效了，读不到就 false
bool SafeRead(const void* src, void* dst, size_t size)
{
    if (src == nullptr || dst == nullptr || size == 0)
        return false;
    __try {
        memcpy(dst, src, size);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void ConsoleLine(const std::wstring& text)
{
    EnterCriticalSection(&g_outLock);
    if (g_consoleOut != INVALID_HANDLE_VALUE) {
        const wchar_t* p = text.c_str();
        DWORD remaining = static_cast<DWORD>(text.size());
        while (remaining > 0) {
            DWORD written = 0;
            if (!WriteConsoleW(g_consoleOut, p, remaining, &written, nullptr) || written == 0)
                break;
            p += written;
            remaining -= written;
        }
        DWORD written = 0;
        WriteConsoleW(g_consoleOut, L"\r\n", 2, &written, nullptr);
    }
    LeaveCriticalSection(&g_outLock);
}

void AppendFmt(std::wstring& out, const wchar_t* fmt, ...)
{
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, fmt);
    const int n = _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n >= 0)
        out.append(buf, static_cast<size_t>(n));
    else
        out.append(buf);    // 截断了也有结尾的空字符
}

void SetupConsole()
{
    if (GetConsoleWindow() == nullptr)
        AllocConsole();     // 控制台没开起来就不打日志了

    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    SetConsoleTitleW(L"QQ Msg Hook - msg_inject");
    g_consoleOut = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
}

std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty())
        return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0)
        return L"<utf8-error>";
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

// QQ 用的是 libc++，这里不能直接套 MSVC 的 string 和 vector
// unknown 后面是起始偏移，改的时侯记得重新核对
#pragma pack(push, 1)

struct QqString {
    uint8_t raw[24];
};

struct QqVector {
    uintptr_t begin;
    uintptr_t end;
    uintptr_t cap;
};

struct NTMsg {
    uint64_t msgId;               // 0x000
    uint64_t msgRandom;           // 0x008
    uint64_t msgSeq;              // 0x010
    uint64_t cntSeq;              // 0x018
    uint32_t chatType;            // 0x020: 1 私聊，2 群聊，更多的我也不知道
    uint32_t msgType;             // 0x024
    uint32_t subMsgType;          // 0x028
    uint32_t sendType;            // 0x02C
    QqString senderUid;           // 0x030
    QqString peerUid;             // 0x048
    uint8_t  unknown_060[0x48];   // 0x060..0x0A7
    uint64_t msgTime;             // 0x0A8
    uint8_t  unknown_0B0[0x18];   // 0x0B0..0x0C7
    uint32_t sendStatus;          // 0x0C8
    uint8_t  unknown_0CC[0x04];   // 0x0CC..0x0CF
    QqString sendRemarkName;      // 0x0D0
    QqString sendMemberName;      // 0x0E8
    QqString sendNickName;        // 0x100
    uint8_t  unknown_118[0x30];   // 0x118..0x147
    QqVector elements;            // 0x148: vector<MsgElement>
    uint8_t  unknown_160[0x2D0];  // 0x160..0x42F
    uint64_t senderUin;           // 0x430: 发送人的 QQ 号
    uint64_t peerUin;             // 0x438: 群号或对方的 QQ 号
    uint8_t  unknown_440[0x198];  // 0x440..0x5D7
};

// 取文本只用到前面这段，没必要把整个 MsgElement 都拷过来
struct MsgElementPrefix {
    uint32_t elementType;         // 0x000: 1 表示文本
    uint8_t  unknown_004[0x44];   // 0x004..0x047
    QqString textContent;         // 0x048: TextElement.content
    uint8_t  unknown_060[0x168];  // 0x060..0x1C7
    uint8_t  hasTextElement;      // 0x1C8: 有没有 textElement
};

// onRecvMsg 的闭包，RCX 指向这里
struct OnRecvClosure {
    uint8_t   unknown_000[0x10];  // 0x00..0x0F
    uintptr_t listener;           // 0x10: NodeIKernelMsgListener*
    uintptr_t msgsBegin;          // 0x18: NTMsg*
    uintptr_t msgsEnd;            // 0x20: NTMsg*，不含末尾
    uintptr_t msgsCap;            // 0x28
};

#pragma pack(pop)

static_assert(sizeof(QqString) == 24, "QqString 的大小应为 24 字节");
static_assert(sizeof(QqVector) == 24, "QqVector 的大小应为 24 字节");
static_assert(sizeof(NTMsg) == 0x5D8, "NTMsg 的大小应为 0x5D8 字节");
static_assert(offsetof(NTMsg, chatType) == 0x20, "NTMsg::chatType 的偏移应为 0x20");
static_assert(offsetof(NTMsg, senderUid) == 0x30, "NTMsg::senderUid 的偏移应为 0x30");
static_assert(offsetof(NTMsg, peerUid) == 0x48, "NTMsg::peerUid 的偏移应为 0x48");
static_assert(offsetof(NTMsg, msgTime) == 0xA8, "NTMsg::msgTime 的偏移应为 0xA8");
static_assert(offsetof(NTMsg, sendStatus) == 0xC8, "NTMsg::sendStatus 的偏移应为 0xC8");
static_assert(offsetof(NTMsg, sendRemarkName) == 0xD0, "NTMsg::sendRemarkName 的偏移应为 0xD0");
static_assert(offsetof(NTMsg, sendMemberName) == 0xE8, "NTMsg::sendMemberName 的偏移应为 0xE8");
static_assert(offsetof(NTMsg, sendNickName) == 0x100, "NTMsg::sendNickName 的偏移应为 0x100");
static_assert(offsetof(NTMsg, elements) == 0x148, "NTMsg::elements 的偏移应为 0x148");
static_assert(offsetof(NTMsg, senderUin) == 0x430, "NTMsg::senderUin 的偏移应为 0x430");
static_assert(offsetof(NTMsg, peerUin) == 0x438, "NTMsg::peerUin 的偏移应为 0x438");
static_assert(sizeof(MsgElementPrefix) == 0x1C9, "MsgElementPrefix 的大小应为 0x1C9 字节");
static_assert(offsetof(MsgElementPrefix, elementType) == 0x000, "MsgElementPrefix::elementType 的偏移应为 0x000");
static_assert(offsetof(MsgElementPrefix, textContent) == 0x48, "MsgElementPrefix::textContent 的偏移应为 0x48");
static_assert(offsetof(MsgElementPrefix, hasTextElement) == 0x1C8, "MsgElementPrefix::hasTextElement 的偏移应为 0x1C8");
static_assert(offsetof(OnRecvClosure, listener) == 0x10, "OnRecvClosure::listener 的偏移应为 0x10");
static_assert(offsetof(OnRecvClosure, msgsBegin) == 0x18, "OnRecvClosure::msgsBegin 的偏移应为 0x18");
static_assert(offsetof(OnRecvClosure, msgsEnd) == 0x20, "OnRecvClosure::msgsEnd 的偏移应为 0x20");
static_assert(offsetof(OnRecvClosure, msgsCap) == 0x28, "OnRecvClosure::msgsCap 的偏移应为 0x28");

constexpr size_t kNTMsgSize = sizeof(NTMsg);
constexpr size_t kMsgElementSize = 0x2F88;   // sizeof(MsgElement)

// libc++ 的 string 看首字节最低位
// 0 短串，高7位是长度，内容从 raw+1 开始
// 1 长串，长度在 raw+8，指针在 raw+16
std::wstring QqStringToWide(const QqString& s)
{
    const uint8_t first = s.raw[0];

    if ((first & 1) == 0) {
        uint64_t len = static_cast<uint64_t>(first >> 1);
        if (len == 0)
            return {};
        if (len > 23)
            len = 23;
        const std::string raw(reinterpret_cast<const char*>(s.raw + 1), static_cast<size_t>(len));
        return Utf8ToWide(raw);
    }

    uint64_t len = 0;
    uint64_t ptr = 0;
    memcpy(&len, s.raw + 8, 8);
    memcpy(&ptr, s.raw + 16, 8);
    if (len == 0)
        return {};
    if (len > 0x100000)
        return L"<bad-str-len>";
    if (ptr == 0)
        return L"<null-str>";

    const size_t n = static_cast<size_t>(std::min<uint64_t>(len, kMaxStringBytes));
    std::string raw(n, '\0');
    if (!SafeRead(reinterpret_cast<const void*>(static_cast<uintptr_t>(ptr)), raw.data(), n))
        return L"<bad-str-ptr>";
    std::wstring w = Utf8ToWide(raw);
    if (len > n)
        w += L"...(truncated)";
    return w;
}

void FormatMessage(std::wstring& out, uintptr_t m, uint64_t idx, uint64_t total)
{
    NTMsg msg;
    if (!SafeRead(reinterpret_cast<const void*>(m), &msg, sizeof(msg))) {
        out += L"  <NTMsg 不可读>\n";
        return;
    }

    const wchar_t* ctLabel = (msg.chatType == 2) ? L"群聊" : (msg.chatType == 1 ? L"私聊" : L"其他");
    AppendFmt(out, L"\n[%llu/%llu] NTMsg @ 0x%llX   chatType=%u(%s)\n",
              static_cast<unsigned long long>(idx), static_cast<unsigned long long>(total),
              static_cast<unsigned long long>(m), msg.chatType, ctLabel);
    AppendFmt(out, L"  msgId=%llu  msgRandom=%llu  msgSeq=%llu  cntSeq=%llu\n",
              static_cast<unsigned long long>(msg.msgId), static_cast<unsigned long long>(msg.msgRandom),
              static_cast<unsigned long long>(msg.msgSeq), static_cast<unsigned long long>(msg.cntSeq));
    AppendFmt(out, L"  msgType=%u  subMsgType=%u  sendType=%u  sendStatus=%u  msgTime=%llu\n",
              msg.msgType, msg.subMsgType, msg.sendType, msg.sendStatus,
              static_cast<unsigned long long>(msg.msgTime));
    AppendFmt(out, L"  senderUin(QQ号)=%llu  peerUin(群号/对方QQ)=%llu\n",
              static_cast<unsigned long long>(msg.senderUin), static_cast<unsigned long long>(msg.peerUin));

    out += L"  senderUid     = " + QqStringToWide(msg.senderUid) + L"\n";
    out += L"  peerUid       = " + QqStringToWide(msg.peerUid) + L"\n";
    out += L"  sendNickName  = " + QqStringToWide(msg.sendNickName) + L"\n";
    out += L"  sendRemarkName= " + QqStringToWide(msg.sendRemarkName) + L"\n";
    out += L"  sendMemberName= " + QqStringToWide(msg.sendMemberName) + L"\n";

    const uint64_t eb = msg.elements.begin;
    const uint64_t ee = msg.elements.end;
    if (ee < eb || ((ee - eb) % kMsgElementSize) != 0) {
        out += L"  elements=<invalid>\n";
        return;
    }

    const uint64_t ecnt = (ee - eb) / kMsgElementSize;
    AppendFmt(out, L"  elements=%llu\n", static_cast<unsigned long long>(ecnt));

    const uint64_t limit = (ecnt < kMaxPrintElements) ? ecnt : kMaxPrintElements;
    for (uint64_t i = 0; i < limit; ++i) {
        const uintptr_t e = static_cast<uintptr_t>(eb + i * kMsgElementSize);
        MsgElementPrefix elem;
        if (!SafeRead(reinterpret_cast<const void*>(e), &elem, sizeof(elem))) {
            AppendFmt(out, L"    elem[%llu] <不可读>\n", static_cast<unsigned long long>(i));
            break;
        }
        AppendFmt(out, L"    elem[%llu] elementType=%u  textFlag=%u",
                  static_cast<unsigned long long>(i), elem.elementType,
                  static_cast<unsigned>(elem.hasTextElement));
        out += L"\n";
        if (elem.elementType == 1 && elem.hasTextElement != 0)
            out += L"      text = " + QqStringToWide(elem.textContent) + L"\n";
    }
    if (ecnt > limit)
        AppendFmt(out, L"    ... 其余 %llu 个元素省略\n", static_cast<unsigned long long>(ecnt - limit));
}

void PrintOnRecvMsg(void* closure)
{
    if (closure == nullptr)
        return;

    OnRecvClosure c;
    if (!SafeRead(closure, &c, sizeof(c)))
        return;

    const uintptr_t begin = c.msgsBegin;
    const uintptr_t end = c.msgsEnd;
    if (end < begin || ((end - begin) % kNTMsgSize) != 0)
        return;

    const uint64_t count = (end - begin) / kNTMsgSize;
    const LONG hit = InterlockedIncrement(&g_hitCounter);

    SYSTEMTIME st;
    GetLocalTime(&st);

    std::wstring out;
    out.reserve(4096);
    out += L"\n";
    out += kRule;
    AppendFmt(out, L"\n[%02u:%02u:%02u.%03u] onRecvMsg 命中 #%ld   closure=0x%llX   NTMsg 条数=%llu\n",
              st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, hit,
              static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(closure)),
              static_cast<unsigned long long>(count));
    if (count == 0)
        out += L"  (空消息数组)\n";

    const uint64_t limit = (count < kMaxPrintMessages) ? count : kMaxPrintMessages;
    for (uint64_t i = 0; i < limit; ++i)
        FormatMessage(out, static_cast<uintptr_t>(begin + i * kNTMsgSize), i + 1, count);
    if (count > limit)
        AppendFmt(out, L"... 其余 %llu 条消息省略\n", static_cast<unsigned long long>(count - limit));

    ConsoleLine(out);
}

void __fastcall HookedOnRecvMsgBody(void* closure)
{
    if (t_inHook) {
        if (g_original != nullptr)
            g_original(closure);
        return;
    }
    t_inHook = true;
    PrintOnRecvMsg(closure);
    t_inHook = false;
    if (g_original != nullptr)
        g_original(closure);
}

const wchar_t* MhStatusName(MH_STATUS s)
{
    switch (s) {
    case MH_OK: return L"操作成功";
    case MH_ERROR_ALREADY_INITIALIZED: return L"MinHook 已初始化";
    case MH_ERROR_NOT_INITIALIZED: return L"MinHook 尚未初始化";
    case MH_ERROR_ALREADY_CREATED: return L"钩子已创建";
    case MH_ERROR_NOT_CREATED: return L"钩子尚未创建";
    case MH_ERROR_ENABLED: return L"钩子已启用";
    case MH_ERROR_DISABLED: return L"钩子未启用";
    case MH_ERROR_NOT_EXECUTABLE: return L"地址无效或不可执行";
    case MH_ERROR_UNSUPPORTED_FUNCTION: return L"目标函数不支持挂钩";
    case MH_ERROR_MEMORY_ALLOC: return L"内存分配失败";
    case MH_ERROR_MEMORY_PROTECT: return L"修改内存保护属性失败";
    case MH_ERROR_MODULE_NOT_FOUND: return L"目标模块未加载";
    case MH_ERROR_FUNCTION_NOT_FOUND: return L"找不到目标函数";
    default: return L"未知错误";
    }
}

DWORD WINAPI InitThread(LPVOID)
{
    SetupConsole();

    std::wstring line;
    line += kRule;
    AppendFmt(line, L"\n QQNT msg_inject (MinHook) 已经加载   PID=%lu\n", GetCurrentProcessId());
    AppendFmt(line, L" 目标: Windows QQ %ls  wrapper.node+0x%llX (NodeIKernelMsgListener::onRecvMsg lambda)\n",
              kExpectedVersion, static_cast<unsigned long long>(kOnRecvMsgBodyRva));
    ConsoleLine(line);

    HMODULE hWrap = nullptr;
    for (int i = 0; i < 40; ++i) {
        hWrap = GetModuleHandleW(L"wrapper.node");
        if (hWrap != nullptr)
            break;
        Sleep(250);
    }
    if (hWrap == nullptr) {
        ConsoleLine(L"[-] 当前进程没有加载 wrapper.node");
        return 0;
    }

    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(hWrap, path, MAX_PATH);
    const uintptr_t base = reinterpret_cast<uintptr_t>(hWrap);
    line.clear();
    AppendFmt(line, L"[+] wrapper.node 基址 = 0x%llX\n    %ls", static_cast<unsigned long long>(base), path);
    ConsoleLine(line);

    const std::wstring wpath(path);
    if (wpath.find(kExpectedVersion) == std::wstring::npos) {
        ConsoleLine(L"[-] wrapper.node 版本不是 9.9.38-55723");
        return 0;
    }

    const uint8_t* target = reinterpret_cast<const uint8_t*>(base + kOnRecvMsgBodyRva);
    uint8_t current[16] = {};
    if (!SafeRead(target, current, sizeof(current)) ||
        memcmp(current, kPrologue, sizeof(current)) != 0) {
        ConsoleLine(L"[-] 目标地址入口字节不匹配");
        return 0;
    }

    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
        ConsoleLine(std::wstring(L"[-] MH_Initialize 失败: ") + MhStatusName(st));
        return 0;
    }
    st = MH_CreateHook(const_cast<LPVOID>(reinterpret_cast<LPCVOID>(target)),
                       reinterpret_cast<LPVOID>(&HookedOnRecvMsgBody),
                       reinterpret_cast<LPVOID*>(&g_original));
    if (st != MH_OK) {
        ConsoleLine(std::wstring(L"[-] MH_CreateHook 失败: ") + MhStatusName(st));
        return 0;
    }
    st = MH_EnableHook(const_cast<LPVOID>(reinterpret_cast<LPCVOID>(target)));
    if (st != MH_OK) {
        ConsoleLine(std::wstring(L"[-] MH_EnableHook 失败: ") + MhStatusName(st));
        return 0;
    }
    g_target = const_cast<uint8_t*>(target);

    line.clear();
    AppendFmt(line, L"[+] Hook 成功\n    目标地址 = 0x%llX (wrapper.node+0x%llX)\n    trampoline = 0x%llX\n[+] 等待消息中... 在群里发消息或让别人发消息，控制台会打印详细 NTMsg 信息。",
              static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(target)),
              static_cast<unsigned long long>(kOnRecvMsgBodyRva),
              static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(g_original)));
    ConsoleLine(line);
    return 0;
}

} // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        InitializeCriticalSection(&g_outLock);
        CreateThread(nullptr, 0, &InitThread, nullptr, 0, nullptr);
        break;
    case DLL_PROCESS_DETACH:
        if (lpReserved == nullptr) {
            if (g_target != nullptr)
                MH_DisableHook(g_target);
            MH_Uninitialize();
            if (g_consoleOut != INVALID_HANDLE_VALUE)
                CloseHandle(g_consoleOut);
        }
        break;
    default:
        break;
    }
    return TRUE;
}
