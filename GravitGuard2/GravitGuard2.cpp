// GravitGuard2.cpp : This file contains the 'main' function. Program execution begins and ends there.
//

#include <iostream>
#include <string>
#include "guard.h"
#include <windows.h>

// Force NVIDIA/AMD enable
extern "C" {
	_declspec(dllexport) DWORD NvOptimusEnablement = 0x00000001;
	__declspec(dllexport) int AmdPowerXpressRequestHighPerformance = 1;
}

std::wstring get_env(LPCWSTR s)
{
	std::wstring appdata(1024, 'X');

	DWORD len = GetEnvironmentVariableW(s, &appdata[0], appdata.size());
	if (len == 0) {
		return std::wstring();
	}
	appdata.resize(len);
	return appdata;
}

int main(int argc, const char** argv)
{
	auto java_home = get_env(L"JAVA_HOME");
	if (java_home.empty()) {
		// Try to find java.exe in PATH and derive JAVA_HOME from it.
		wchar_t javaPath[MAX_PATH] = {};
		DWORD found = SearchPathW(NULL, L"java", L".exe", MAX_PATH, javaPath, NULL);
		if (found != 0) {
			std::wstring javaBin(javaPath);
			auto binPos = javaBin.rfind(L"\\bin\\");
			if (binPos != std::wstring::npos) {
				java_home = javaBin.substr(0, binPos);
			}
		}
		if (java_home.empty()) {
			MessageBoxW(NULL,
				L"JAVA_HOME is not set and java.exe was not found in PATH.\nPlease install Java and set JAVA_HOME.",
				L"GravitGuard Error", MB_OK | MB_ICONERROR);
			return 1;
		}
	}
	run_java(java_home, argc, argv);
	return 0;
}
