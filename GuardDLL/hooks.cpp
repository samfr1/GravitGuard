#include "pch.h"
#include <jni.h>
#include <jvmti.h>
#include "guard.h"
#include "GravitGuard.h"
#include "GuardDetour.h"
#include "WindowsInternalDefines.h"
#include "xorstr.hpp"
#include <string_view>
#include "Logger.h"
#include <iostream>
#include <psapi.h>
#include <vector>

using namespace GuardLibraryDefines;

GuardDetour<GuardLibraryDefines::LdrLoadDll*>* ldrLoadDllHook = nullptr;
GuardDetour<GuardLibraryDefines::LdrpLoadDll*>* ldrpLoadDllHook = nullptr;
GuardDetour<decltype(&LoadLibraryW)>* loadLibraryWHook = nullptr;
GuardDetour<decltype(&LoadLibraryA)>* loadLibraryAHook = nullptr;
GuardDetour<decltype(JNIInvokeInterface_::GetEnv)>* getEnvHook = nullptr;
GuardDetour<decltype(JNIInvokeInterface_::AttachCurrentThread)>* attachCurrentThreadHook = nullptr;
GuardDetour<decltype(JNIInvokeInterface_::AttachCurrentThreadAsDaemon)>* attachCurrentThreadAsDaemonHook = nullptr;
GuardDetour<decltype(&GetProcAddress)>* getProcAddressHook = nullptr;
GuardDetour<decltype(&VirtualProtectEx)>* virtualProtectExHook = nullptr;
GuardDetour<decltype(&VirtualProtect)>* virtualProtectHook = nullptr;
GuardDetour<GuardLibraryDefines::NtProtectVirtualMemory_t>* ntProtectVirtualMemoryHook = nullptr;
GuardDetour<GuardLibraryDefines::NtWriteVirtualMemory_t>* ntWriteVirtualMemoryHook = nullptr;
GuardDetour<GuardLibraryDefines::NtCreateThreadEx_t>* ntCreateThreadExHook = nullptr;
GuardDetour<GuardLibraryDefines::NtMapViewOfSection_t>* ntMapViewOfSectionHook = nullptr;
GuardDetour<GuardLibraryDefines::NtAllocateVirtualMemory_t>* ntAllocateVirtualMemoryHook = nullptr;

volatile void* always_null = NULL;
inline void makesegfault() {
	always_null = (void*) 0xDEADDEAD;
}

void blackhole_function() {

}

// Helper — does this protection flag enable execution?
inline bool isExecutableProtect(DWORD protect) {
	// Strip out PAGE_GUARD / PAGE_NOCACHE / PAGE_WRITECOMBINE modifier bits before testing.
	DWORD base = protect & 0xFF;
	return (base == PAGE_EXECUTE) ||
	       (base == PAGE_EXECUTE_READ) ||
	       (base == PAGE_EXECUTE_READWRITE) ||
	       (base == PAGE_EXECUTE_WRITECOPY);
}

inline void checkTerminateActions(GravitGuard::CheckResultAll result) {
	if (result.result == GravitGuard::CheckResult::TERMINATE_THREAD) {
		TerminateThread(GetCurrentThread(), -8591);
		makesegfault();
	}
	if (result.result == GravitGuard::CheckResult::TERMINATE_APP) {
		TerminateProcess(GetCurrentProcess(), -8592);
		makesegfault();
	}
	if (result.result == GravitGuard::CheckResult::INFINITE_SLEEP) {
		Sleep(60 * 60 * 24 * 356 * 1000);
		makesegfault();
	}
}

NTSTATUS NTAPI LdrLoadDllHook(UINT32 Flags, PUINT32 Reserved, PUNICODE_STRING ModuleFileName, PHANDLE ModuleHandle) {
	std::wstring_view fileName(ModuleFileName->Buffer, ModuleFileName->Length/2);
#ifdef ENABLE_DLL_THREAD_LOCAL_OPTIMIZATION
	thread_local std::vector<std::wstring> checked;
	for (auto l : checked) {
		if (l == fileName) {
			return ldrLoadDllHook->call_original(std::move(Flags), std::move(Reserved), std::move(ModuleFileName), std::move(ModuleHandle));
		}
	}
#endif
	logger.log(Logger::Level::DEBUG, L"LdrLoadDll {}", fileName);
	auto source = gg->getSource(fileName);
	auto result = gg->check(source);
	checkTerminateActions(result);
	if (result.result == GravitGuard::CheckResult::CANCEL) {
		logger.log(Logger::Level::CRITICAL, L"LdrLoadDll {} cancelled", fileName);
		return -1;
	}
	if (result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
		logger.log(Logger::Level::CRITICAL, L"LdrLoadDll {} only signed", fileName);
		Flags |= LOAD_LIBRARY_REQUIRE_SIGNED_TARGET;
	}
	if (!gg->is_known_module(fileName)) {
		gg->add_known_module(fileName);
	}
	auto retCode = ldrLoadDllHook->call_original(std::move(Flags), std::move(Reserved), std::move(ModuleFileName), std::move(ModuleHandle));
	if (NT_SUCCESS(retCode)) {
		auto realModuleFileName = gg->getModuleFileName(*((HMODULE*)ModuleHandle));
		if (fileName != realModuleFileName) {
			logger.log(Logger::Level::DEBUG, L"Found module {}: {}", fileName, realModuleFileName);
			if (!gg->is_known_module(realModuleFileName)) {
				gg->add_known_module(realModuleFileName);
			}
		}
#ifdef ENABLE_DLL_THREAD_LOCAL_OPTIMIZATION
		checked.push_back(std::wstring(fileName));
#endif
	}
	else {
		logger.log(Logger::Level::DEBUG, L"Fail to load module {}", fileName);
	}
	return retCode;
}

NTSTATUS NTAPI LdrpLoadDllHook(BOOLEAN Redirected, PWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, PVOID* BaseAddress, BOOLEAN CallInit) {
	std::wstring_view fileName(DllPath);
	logger.log(Logger::Level::DEBUG, L"LdrpLoadDll {}", fileName);
	auto source = gg->getSource(fileName);
	auto result = gg->check(source);
	checkTerminateActions(result);
	if (result.result == GravitGuard::CheckResult::CANCEL) {
		return -1;
	}
	if (result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
		*DllCharacteristics |= LOAD_LIBRARY_REQUIRE_SIGNED_TARGET;
	}
	gg->add_known_module(fileName);
	return ldrpLoadDllHook->call_original(std::move(Redirected), std::move(DllPath), std::move(DllCharacteristics), std::move(DllName), std::move(BaseAddress), std::move(CallInit));
}

HMODULE WINAPI LoadLibraryWHook(LPCWSTR lpLibFileName) {
	if (lpLibFileName == nullptr) {
		return loadLibraryWHook->call_original(std::move(lpLibFileName));
	}
	std::wstring_view fileName(lpLibFileName);
	logger.log(Logger::Level::TRACE, L"loadLibraryW {}", fileName);
	auto source = gg->getSource(fileName);
	auto result = gg->check(source);
	checkTerminateActions(result);
	if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
		return NULL;
	}
	return loadLibraryWHook->call_original(std::move(lpLibFileName));
}

HMODULE WINAPI LoadLibraryAHook(LPCSTR lpLibFileName) {
	if (lpLibFileName == nullptr) {
		return loadLibraryAHook->call_original(std::move(lpLibFileName));
	}
	// Convert narrow string to wide so we can properly classify the source.
	int wlen = MultiByteToWideChar(CP_ACP, 0, lpLibFileName, -1, nullptr, 0);
	std::wstring wideName;
	if (wlen > 0) {
		wideName.resize(static_cast<size_t>(wlen) - 1);
		MultiByteToWideChar(CP_ACP, 0, lpLibFileName, -1, wideName.data(), wlen);
	}
	auto source = wideName.empty() ? GravitGuard::DLLSource::UNKNOWN_MEMORY : gg->getSource(wideName);
	auto result = gg->check(source);
	checkTerminateActions(result);
	if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
		return NULL;
	}
	return loadLibraryAHook->call_original(std::move(lpLibFileName));
}

jint JNICALL GetEnvHook(JavaVM* vm, void** penv, jint version) {
	// IMPORTANT: do NOT skip on subsequent calls from the same thread.
	// The previous "thread_local checked" early-return was a bypass.
	auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
	auto result = gg->check(source);
	checkTerminateActions(result);
	if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
		return JNI_ERR;
	}
	return getEnvHook->call_original(std::move(vm), std::move(penv), std::move(version));
}

jint JNICALL AttachCurrentThreadHook(JavaVM* vm, void** penv, void* args) {
	auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
	auto result = gg->check(source);
	checkTerminateActions(result);
	if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
		return JNI_ERR;
	}
	return attachCurrentThreadHook->call_original(std::move(vm), std::move(penv), std::move(args));
}

jint JNICALL AttachCurrentThreadAsDaemonHook(JavaVM* vm, void** penv, void* args) {
	auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
	auto result = gg->check(source);
	checkTerminateActions(result);
	if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
		return JNI_ERR;
	}
	return attachCurrentThreadAsDaemonHook->call_original(std::move(vm), std::move(penv), std::move(args));
}

FARPROC
WINAPI
GetProcAddressHook(
	_In_ HMODULE hModule,
	_In_ LPCSTR lpProcName
) {
	// The TrustedContextLock check is the authoritative gate. The previous
	// per-thread "verified" flag has been removed because it permanently
	// disabled checks for the rest of the thread's life after a single pass.
	if (!gg->is_trusted_context()) {
		auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
		auto result = gg->check(source);
		checkTerminateActions(result);
		if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
			return (FARPROC) &blackhole_function;
		}
	}
	return getProcAddressHook->call_original(std::move(hModule), std::move(lpProcName));
}

BOOL
WINAPI
VirtualProtectExHook(
	_In_ HANDLE hProcess,
	_In_ LPVOID lpAddress,
	_In_ SIZE_T dwSize,
	_In_ DWORD flNewProtect,
	PDWORD lpflOldProtect
) {
	// Only police protection changes against our own process. Cross-process
	// VirtualProtectEx targets are not our concern (and could legitimately
	// be used by debugging tooling against unrelated processes).
	if (hProcess != GetCurrentProcess() && hProcess != (HANDLE)-1) {
		return virtualProtectExHook->call_original(std::move(hProcess), std::move(lpAddress), std::move(dwSize), std::move(flNewProtect), std::move(lpflOldProtect));
	}
	if ((!gg->is_trusted_context()) && isExecutableProtect(flNewProtect)) {
		auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
		auto result = gg->check(source);
		checkTerminateActions(result);
		if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
			return FALSE;
		}
	}
	return virtualProtectExHook->call_original(std::move(hProcess), std::move(lpAddress), std::move(dwSize), std::move(flNewProtect), std::move(lpflOldProtect));
}

BOOL
WINAPI
VirtualProtectHook(
	_In_  LPVOID lpAddress,
	_In_  SIZE_T dwSize,
	_In_  DWORD flNewProtect,
	PDWORD lpflOldProtect
) {
	if ((!gg->is_trusted_context()) && isExecutableProtect(flNewProtect)) {
		auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
		auto result = gg->check(source);
		checkTerminateActions(result);
		if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
			return FALSE;
		}
	}
	return virtualProtectHook->call_original(std::move(lpAddress), std::move(dwSize), std::move(flNewProtect), std::move(lpflOldProtect));
}

NTSTATUS NTAPI NtProtectVirtualMemoryHook(
	HANDLE ProcessHandle,
	PVOID* BaseAddress,
	PSIZE_T RegionSize,
	ULONG NewProtect,
	PULONG OldProtect
) {
	// Only intercept changes within our own process. Cross-process protect
	// is rare and not part of our threat model here.
	if (ProcessHandle != GetCurrentProcess() && ProcessHandle != (HANDLE)-1) {
		return ntProtectVirtualMemoryHook->call_original(std::move(ProcessHandle), std::move(BaseAddress), std::move(RegionSize), std::move(NewProtect), std::move(OldProtect));
	}
	if ((!gg->is_trusted_context()) && isExecutableProtect(NewProtect)) {
		auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
		auto result = gg->check(source);
		checkTerminateActions(result);
		if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
			return STATUS_ACCESS_DENIED;
		}
	}
	return ntProtectVirtualMemoryHook->call_original(std::move(ProcessHandle), std::move(BaseAddress), std::move(RegionSize), std::move(NewProtect), std::move(OldProtect));
}

NTSTATUS NTAPI NtWriteVirtualMemoryHook(
	HANDLE ProcessHandle,
	PVOID BaseAddress,
	PVOID Buffer,
	SIZE_T NumberOfBytesToWrite,
	PSIZE_T NumberOfBytesWritten
) {
	if (ProcessHandle == GetCurrentProcess() || ProcessHandle == (HANDLE)-1) {
		if (!gg->is_trusted_context()) {
			auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
			auto result = gg->check(source);
			checkTerminateActions(result);
			if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
				return STATUS_ACCESS_DENIED;
			}
		}
	}
	return ntWriteVirtualMemoryHook->call_original(std::move(ProcessHandle), std::move(BaseAddress), std::move(Buffer), std::move(NumberOfBytesToWrite), std::move(NumberOfBytesWritten));
}

NTSTATUS NTAPI NtCreateThreadExHook(
	PHANDLE ThreadHandle,
	ACCESS_MASK DesiredAccess,
	PVOID ObjectAttributes,
	HANDLE ProcessHandle,
	PVOID StartRoutine,
	PVOID Argument,
	ULONG CreateFlags,
	SIZE_T ZeroBits,
	SIZE_T StackSize,
	SIZE_T MaximumStackSize,
	PVOID AttributeList
) {
	if (!gg->is_trusted_context()) {
		auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
		auto result = gg->check(source);
		checkTerminateActions(result);
		if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
			return STATUS_ACCESS_DENIED;
		}
	}
	return ntCreateThreadExHook->call_original(std::move(ThreadHandle), std::move(DesiredAccess), std::move(ObjectAttributes), std::move(ProcessHandle), std::move(StartRoutine), std::move(Argument), std::move(CreateFlags), std::move(ZeroBits), std::move(StackSize), std::move(MaximumStackSize), std::move(AttributeList));
}

NTSTATUS NTAPI NtMapViewOfSectionHook(
	HANDLE SectionHandle,
	HANDLE ProcessHandle,
	PVOID* BaseAddress,
	ULONG_PTR ZeroBits,
	SIZE_T CommitSize,
	PLARGE_INTEGER SectionOffset,
	PSIZE_T ViewSize,
	DWORD InheritDisposition,
	ULONG AllocationType,
	ULONG Win32Protect
) {
	if ((ProcessHandle == GetCurrentProcess() || ProcessHandle == (HANDLE)-1) &&
		isExecutableProtect(Win32Protect)) {
		if (!gg->is_trusted_context()) {
			auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
			auto result = gg->check(source);
			checkTerminateActions(result);
			if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
				return STATUS_ACCESS_DENIED;
			}
		}
	}
	return ntMapViewOfSectionHook->call_original(std::move(SectionHandle), std::move(ProcessHandle), std::move(BaseAddress), std::move(ZeroBits), std::move(CommitSize), std::move(SectionOffset), std::move(ViewSize), std::move(InheritDisposition), std::move(AllocationType), std::move(Win32Protect));
}

NTSTATUS NTAPI NtAllocateVirtualMemoryHook(
	HANDLE ProcessHandle,
	PVOID* BaseAddress,
	ULONG_PTR ZeroBits,
	PSIZE_T RegionSize,
	ULONG AllocationType,
	ULONG Protect
) {
	if ((ProcessHandle == GetCurrentProcess() || ProcessHandle == (HANDLE)-1) &&
		((AllocationType & MEM_COMMIT) != 0) &&
		isExecutableProtect(Protect)) {
		if (!gg->is_trusted_context()) {
			auto source = GravitGuard::DLLSource::UNKNOWN_MEMORY;
			auto result = gg->check(source);
			checkTerminateActions(result);
			if (result.result == GravitGuard::CheckResult::CANCEL || result.result == GravitGuard::CheckResult::ONLY_SIGNED) {
				return STATUS_ACCESS_DENIED;
			}
		}
	}
	return ntAllocateVirtualMemoryHook->call_original(std::move(ProcessHandle), std::move(BaseAddress), std::move(ZeroBits), std::move(RegionSize), std::move(AllocationType), std::move(Protect));
}

// Background hook integrity monitor — pure Win32 thread (NOT std::thread) so it
// does not pull in CRT thread infrastructure that itself may be hooked.
//
// NOTE on GuardDetour::isHooked() semantics: it returns TRUE when the current
// prologue bytes at the target function equal the bytes captured at hook-
// creation time. After MH_EnableHook installs the JMP trampoline the prologue
// no longer equals the original bytes, so a healthy hook returns FALSE.
// If isHooked() flips back to TRUE after we enabled the hook, that means the
// trampoline has been overwritten / restored — the hook was removed.
static DWORD WINAPI hookIntegrityThreadProc(LPVOID /*param*/) {
	for (;;) {
		Sleep(2000);
		// A hook is "tampered" if the original prologue bytes are present
		// again (isHooked() == true).
		auto tampered = [](auto* h) -> bool {
			if (!h) return false; // not initialised yet — nothing to compare
			return h->isHooked();
		};
		bool ok = true;
		if (ldrLoadDllHook && tampered(ldrLoadDllHook)) ok = false;
		if (getProcAddressHook && tampered(getProcAddressHook)) ok = false;
		if (virtualProtectHook && tampered(virtualProtectHook)) ok = false;
		if (virtualProtectExHook && tampered(virtualProtectExHook)) ok = false;
		if (ntProtectVirtualMemoryHook && tampered(ntProtectVirtualMemoryHook)) ok = false;
		if (ntWriteVirtualMemoryHook && tampered(ntWriteVirtualMemoryHook)) ok = false;
		if (ntCreateThreadExHook && tampered(ntCreateThreadExHook)) ok = false;
		if (ntMapViewOfSectionHook && tampered(ntMapViewOfSectionHook)) ok = false;
		if (ntAllocateVirtualMemoryHook && tampered(ntAllocateVirtualMemoryHook)) ok = false;
		if (getEnvHook && tampered(getEnvHook)) ok = false;
		if (attachCurrentThreadHook && tampered(attachCurrentThreadHook)) ok = false;
		if (attachCurrentThreadAsDaemonHook && tampered(attachCurrentThreadAsDaemonHook)) ok = false;
		if (loadLibraryAHook && tampered(loadLibraryAHook)) ok = false;
		if (loadLibraryWHook && tampered(loadLibraryWHook)) ok = false;
		if (!ok) {
			TerminateProcess(GetCurrentProcess(), -8595);
			makesegfault();
		}
	}
	return 0;
}

void startHookIntegrityThread() {
	HANDLE h = CreateThread(nullptr, 0, hookIntegrityThreadProc, nullptr, 0, nullptr);
	if (h != nullptr) {
		CloseHandle(h);
	}
}

void GravitGuard::initHooks()
{
	TrustedContextLock _l;
	auto originalLdrLoadDll = getAddress<GuardLibraryDefines::LdrLoadDll*>(module_ntdll, xorstr_("LdrLoadDll"));
	ldrLoadDllHook = new GuardDetour<GuardLibraryDefines::LdrLoadDll*>(originalLdrLoadDll, &LdrLoadDllHook);
	ldrLoadDllHook->hook();
	getProcAddressHook = new GuardDetour<decltype(&GetProcAddress)>(&GetProcAddress, &GetProcAddressHook);
	getProcAddressHook->hook();
	virtualProtectHook = new GuardDetour<decltype(&VirtualProtect)>(&VirtualProtect, &VirtualProtectHook);
	virtualProtectHook->hook();
	virtualProtectExHook = new GuardDetour<decltype(&VirtualProtectEx)>(&VirtualProtectEx, &VirtualProtectExHook);
	virtualProtectExHook->hook();

	// NT-level hooks — bypass for VirtualProtect / VirtualAlloc / etc. that
	// callers may use to dodge the kernel32/kernelbase wrappers.
	{
		auto original = getAddress<GuardLibraryDefines::NtProtectVirtualMemory_t>(module_ntdll, xorstr_("NtProtectVirtualMemory"));
		if (original != nullptr) {
			ntProtectVirtualMemoryHook = new GuardDetour<GuardLibraryDefines::NtProtectVirtualMemory_t>(original, &NtProtectVirtualMemoryHook);
			ntProtectVirtualMemoryHook->hook();
		}
	}
	{
		auto original = getAddress<GuardLibraryDefines::NtWriteVirtualMemory_t>(module_ntdll, xorstr_("NtWriteVirtualMemory"));
		if (original != nullptr) {
			ntWriteVirtualMemoryHook = new GuardDetour<GuardLibraryDefines::NtWriteVirtualMemory_t>(original, &NtWriteVirtualMemoryHook);
			ntWriteVirtualMemoryHook->hook();
		}
	}
	{
		auto original = getAddress<GuardLibraryDefines::NtCreateThreadEx_t>(module_ntdll, xorstr_("NtCreateThreadEx"));
		if (original != nullptr) {
			ntCreateThreadExHook = new GuardDetour<GuardLibraryDefines::NtCreateThreadEx_t>(original, &NtCreateThreadExHook);
			ntCreateThreadExHook->hook();
		}
	}
	{
		auto original = getAddress<GuardLibraryDefines::NtMapViewOfSection_t>(module_ntdll, xorstr_("NtMapViewOfSection"));
		if (original != nullptr) {
			ntMapViewOfSectionHook = new GuardDetour<GuardLibraryDefines::NtMapViewOfSection_t>(original, &NtMapViewOfSectionHook);
			ntMapViewOfSectionHook->hook();
		}
	}
	{
		auto original = getAddress<GuardLibraryDefines::NtAllocateVirtualMemory_t>(module_ntdll, xorstr_("NtAllocateVirtualMemory"));
		if (original != nullptr) {
			ntAllocateVirtualMemoryHook = new GuardDetour<GuardLibraryDefines::NtAllocateVirtualMemory_t>(original, &NtAllocateVirtualMemoryHook);
			ntAllocateVirtualMemoryHook->hook();
		}
	}

	//auto originalLdrpLoadDll = getAddress<GuardLibraryDefines::LdrpLoadDll*>(module_kernelbase, xorstr_("LdrpLoadDll"));
	//ldrpLoadDllHook = new GuardDetour<GuardLibraryDefines::LdrpLoadDll*>(originalLdrpLoadDll, &LdrpLoadDllHook);
	//ldrpLoadDllHook->hook();
	{
		// Enumerate the currently loaded modules dynamically — the previous
		// fixed 1024-entry stack buffer was a silent truncation hazard.
		DWORD cbNeeded = 0;
		EnumProcessModules(GetCurrentProcess(), nullptr, 0, &cbNeeded);
		if (cbNeeded == 0) {
			makesegfault();
		}
		std::vector<HMODULE> modules(cbNeeded / sizeof(HMODULE));
		DWORD cbNeeded2 = 0;
		auto result = EnumProcessModules(GetCurrentProcess(), modules.data(), cbNeeded, &cbNeeded2);
		if (!result) {
			makesegfault();
		}
		DWORD count = cbNeeded2 / sizeof(HMODULE);
		if (count > modules.size()) {
			count = static_cast<DWORD>(modules.size());
		}
		for (DWORD i = 0; i < count; i++) {
			std::wstring filePath = getModuleFileName(modules[i]);
			add_known_module(filePath);
#ifdef GUARD_DEBUG
			logger.log(Logger::Level::TRACE, L"Known module by startup {}", filePath);
#endif
		}
	}
	loadLibraryAHook = new GuardDetour<decltype(&LoadLibraryA)>(&LoadLibraryA, &LoadLibraryAHook);
	loadLibraryAHook->hook();
	loadLibraryWHook = new GuardDetour<decltype(&LoadLibraryW)>(&LoadLibraryW, &LoadLibraryWHook);
	loadLibraryWHook->hook();

	startHookIntegrityThread();
}

JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* jvm, char* options, void* reserved) {
	TrustedContextLock _l;
	getEnvHook = new GuardDetour<decltype(JNIInvokeInterface_::GetEnv)>(jvm->functions->GetEnv, &GetEnvHook);
	getEnvHook->hook();
	attachCurrentThreadHook = new GuardDetour<decltype(JNIInvokeInterface_::AttachCurrentThread)>(jvm->functions->AttachCurrentThread, &AttachCurrentThreadHook);
	attachCurrentThreadHook->hook();
	attachCurrentThreadAsDaemonHook = new GuardDetour<decltype(JNIInvokeInterface_::AttachCurrentThreadAsDaemon)>(jvm->functions->AttachCurrentThreadAsDaemon, &AttachCurrentThreadAsDaemonHook);
	attachCurrentThreadAsDaemonHook->hook();
	HMODULE jvm_module = GetModuleHandleA(xorstr_("jvm.dll"));
	gg->set_jvm_module(jvm_module);
	jvmtiError error;
	jint res;
	jvmtiEnv* jvmti = NULL;
	JNIEnv* jniEnv = NULL;
	res = jvm->GetEnv((void**)&jniEnv, JNI_VERSION_1_8);

	if (res != JNI_OK || jniEnv == NULL)
	{
		return JNI_OK;
	}
	return JNI_OK;
}
