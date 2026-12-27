// IFileOpenDialog and IFileSaveDialog.
#include "file_dialog.hpp"

#include <windows.h>
// After windows.h.
#include <shobjidl.h>

#include <format>
#include <memory>

namespace browser {

namespace {

	struct release
	{
		void operator()(IUnknown *p) const noexcept { p->Release(); }
	};
	template<class T> using com_ptr = std::unique_ptr<T, release>;

	auto wide(const std::string &text) -> std::wstring
	{
		const int n = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
		std::wstring out(static_cast<std::size_t>(n), L'\0');
		MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), n);
		return out;
	}

	auto utf8(const wchar_t *text) -> std::string
	{
		const int n = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
		if (n <= 1) {
			return {};
		}
		std::string out(static_cast<std::size_t>(n), '\0');
		WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), n, nullptr, nullptr);
		out.pop_back();// the terminator
		return out;
	}

	auto failure(HRESULT hr) -> std::unexpected<std::string>
	{
		return std::unexpected(std::format(
		  "Windows could not open its file window: type the path instead (0x{:08X})", static_cast<unsigned long>(hr)));
	}

	auto ask(const file_request &r) -> std::expected<std::optional<std::string>, std::string>
	{
		IFileDialog *raw = nullptr;
		HRESULT hr = CoCreateInstance(r.save ? CLSID_FileSaveDialog : CLSID_FileOpenDialog,
		  nullptr,
		  CLSCTX_INPROC_SERVER,
		  IID_PPV_ARGS(&raw));
		if (FAILED(hr)) {
			return failure(hr);
		}
		const com_ptr<IFileDialog> dialog(raw);
		FILEOPENDIALOGOPTIONS options{};
		dialog->GetOptions(&options);
		options |= FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR;
		options |= r.save ? FOS_OVERWRITEPROMPT : FOS_FILEMUSTEXIST;
		dialog->SetOptions(options);
		dialog->SetTitle(wide(r.title).c_str());

		std::vector<std::pair<std::wstring, std::wstring>> texts;
		for (const auto &f : r.filters) {
			std::wstring patterns;
			for (const auto &e : f.extensions) {
				patterns += (patterns.empty() ? L"*." : L";*.") + wide(e);
			}
			texts.emplace_back(wide(f.name), std::move(patterns));
		}
		texts.emplace_back(L"All files", L"*.*");
		std::vector<COMDLG_FILTERSPEC> specs;
		specs.reserve(texts.size());
		for (const auto &[name, patterns] : texts) {
			specs.push_back({ name.c_str(), patterns.c_str() });
		}
		dialog->SetFileTypes(static_cast<UINT>(specs.size()), specs.data());
		if (r.save && !r.filters.empty() && !r.filters.front().extensions.empty()) {
			dialog->SetDefaultExtension(wide(r.filters.front().extensions.front()).c_str());
		}
		const auto at = start_of(r.start);
		if (!at.folder.empty()) {
			// Its own separators only: the shell refuses "/".
			const auto folder = std::filesystem::path(wide(at.folder)).make_preferred();
			IShellItem *item = nullptr;
			if (SUCCEEDED(SHCreateItemFromParsingName(folder.c_str(), nullptr, IID_PPV_ARGS(&item)))) {
				const com_ptr<IShellItem> owned(item);
				dialog->SetFolder(item);
			}
		}
		if (r.save && !at.name.empty()) {
			dialog->SetFileName(wide(at.name).c_str());
		}

		hr = dialog->Show(reinterpret_cast<HWND>(r.owner));
		if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
			return std::nullopt;
		}
		if (FAILED(hr)) {
			return failure(hr);
		}
		IShellItem *chosen = nullptr;
		if (hr = dialog->GetResult(&chosen); FAILED(hr)) {
			return failure(hr);
		}
		const com_ptr<IShellItem> owned(chosen);
		PWSTR path = nullptr;
		if (hr = chosen->GetDisplayName(SIGDN_FILESYSPATH, &path); FAILED(hr)) {
			return failure(hr);
		}
		auto out = utf8(path);
		CoTaskMemFree(path);
		return out;
	}

}// namespace

// `stop` goes unused: the window keeps its owner disabled, so nothing in the
// app can ask for another meanwhile.
auto choose_file(const file_request &request, std::stop_token /*stop*/)
  -> std::expected<std::optional<std::string>, std::string>
{
	const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
	if (FAILED(hr)) {
		return failure(hr);
	}
	auto chosen = ask(request);
	CoUninitialize();
	return chosen;
}

}// namespace browser
