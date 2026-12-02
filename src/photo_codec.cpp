// The platform's JPEG encoder for photo.hpp: Windows Imaging Component, part of
// Windows (no library to ship). Elsewhere none: see platform_jpeg_encoder().
#include "photo.hpp"

#ifdef _WIN32

#include <windows.h>
// After windows.h.
#include <objbase.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace browser {

namespace {

	using Microsoft::WRL::ComPtr;

	// COM on this thread for the call's duration: a thread that has it already
	// (Slint's UI thread, apartment-threaded) keeps its own.
	class com_scope
	{
	  public:
		com_scope() : hr_(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
		~com_scope()
		{
			if (SUCCEEDED(hr_)) {
				CoUninitialize();
			}
		}
		com_scope(const com_scope &) = delete;
		auto operator=(const com_scope &) -> com_scope & = delete;

		[[nodiscard]] auto usable() const noexcept -> bool { return SUCCEEDED(hr_) || hr_ == RPC_E_CHANGED_MODE; }

	  private:
		HRESULT hr_;
	};

	auto encode_jpeg(const rgb_image &image, int quality) -> std::optional<std::string>
	{
		if (image.width == 0 || image.height == 0
			|| image.pixels.size() != static_cast<std::size_t>(image.width) * image.height * 3) {
			return std::nullopt;
		}
		const com_scope com;
		if (!com.usable()) {
			return std::nullopt;
		}
		ComPtr<IWICImagingFactory> factory;
		if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)))) {
			return std::nullopt;
		}
		ComPtr<IStream> stream;
		if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream))) {
			return std::nullopt;
		}
		ComPtr<IWICBitmapEncoder> encoder;
		if (FAILED(factory->CreateEncoder(GUID_ContainerFormatJpeg, nullptr, &encoder))
			|| FAILED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache))) {
			return std::nullopt;
		}
		ComPtr<IWICBitmapFrameEncode> frame;
		ComPtr<IPropertyBag2> options;
		if (FAILED(encoder->CreateNewFrame(&frame, &options))) {
			return std::nullopt;
		}
		PROPBAG2 option{};
		option.pstrName = const_cast<LPOLESTR>(L"ImageQuality");
		VARIANT value{};
		VariantInit(&value);
		value.vt = VT_R4;
		value.fltVal = static_cast<float>(std::clamp(quality, 1, 100)) / 100.0F;
		if (FAILED(options->Write(1, &option, &value)) || FAILED(frame->Initialize(options.Get()))
			|| FAILED(frame->SetSize(image.width, image.height))) {
			return std::nullopt;
		}
		WICPixelFormatGUID format = GUID_WICPixelFormat24bppBGR;
		if (FAILED(frame->SetPixelFormat(&format)) || !IsEqualGUID(format, GUID_WICPixelFormat24bppBGR)) {
			return std::nullopt;
		}
		// WIC's rows are BGR, each padded to 4 bytes.
		const UINT stride = (image.width * 3 + 3) & ~3U;
		std::vector<BYTE> bgr(static_cast<std::size_t>(stride) * image.height);
		for (std::uint32_t y = 0; y < image.height; ++y) {
			for (std::uint32_t x = 0; x < image.width; ++x) {
				const auto *p = &image.pixels[(static_cast<std::size_t>(y) * image.width + x) * 3];
				auto *q = &bgr[static_cast<std::size_t>(y) * stride + static_cast<std::size_t>(x) * 3];
				q[0] = p[2];
				q[1] = p[1];
				q[2] = p[0];
			}
		}
		if (FAILED(frame->WritePixels(image.height, stride, static_cast<UINT>(bgr.size()), bgr.data()))
			|| FAILED(frame->Commit()) || FAILED(encoder->Commit())) {
			return std::nullopt;
		}
		HGLOBAL memory = nullptr;
		STATSTG stat{};
		if (FAILED(GetHGlobalFromStream(stream.Get(), &memory)) || FAILED(stream->Stat(&stat, STATFLAG_NONAME))) {
			return std::nullopt;
		}
		const auto size = static_cast<std::size_t>(stat.cbSize.QuadPart);
		const void *data = GlobalLock(memory);
		if (data == nullptr) {
			return std::nullopt;
		}
		std::string out(size, '\0');
		std::memcpy(out.data(), data, size);
		GlobalUnlock(memory);
		return out;
	}

}// namespace

auto platform_jpeg_encoder() -> jpeg_encoder { return encode_jpeg; }

}// namespace browser

#else

namespace browser {

// No encoder linked here: Slint's image loader decodes only, and no JPEG
// library is a dependency elsewhere. prepare_photo() then takes JPEG files
// within the size budget as they are.
auto platform_jpeg_encoder() -> jpeg_encoder { return {}; }

}// namespace browser

#endif
