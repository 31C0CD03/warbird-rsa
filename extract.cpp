#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <limits>
#include <string>
#include <vector>

static constexpr std::size_t WORDS_PER_BLOCK = 64;
static constexpr std::size_t MAX_TRACE       = 1'000'000;

struct PreparedImage
{
	std::wstring load_path;
	std::wstring temporary_path;
	std::size_t image_size = 0;

	PreparedImage()                                  = default;
	PreparedImage( const PreparedImage& )            = delete;
	PreparedImage& operator=( const PreparedImage& ) = delete;

	~PreparedImage()
	{
		if ( !temporary_path.empty() )
		{
			DeleteFileW( temporary_path.c_str() );
		}
	}
};

static bool get_full_path( const wchar_t* path, std::wstring& output )
{
	const DWORD needed = GetFullPathNameW( path, 0, nullptr, nullptr );
	if ( needed == 0 )
	{
		return false;
	}

	std::vector<wchar_t> buffer( static_cast<std::size_t>( needed ) + 1 );
	const DWORD written = GetFullPathNameW( path, static_cast<DWORD>( buffer.size() ), buffer.data(), nullptr );

	if ( written == 0 || written >= buffer.size() )
	{
		return false;
	}

	output.assign( buffer.data(), written );
	return true;
}

static bool read_file( const std::wstring& path, std::vector<std::uint8_t>& data )
{
	HANDLE file = CreateFileW( path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr );

	if ( file == INVALID_HANDLE_VALUE )
	{
		return false;
	}

	LARGE_INTEGER size{};
	if ( !GetFileSizeEx( file, &size ) || size.QuadPart <= 0 || static_cast<unsigned long long>( size.QuadPart ) > std::numeric_limits<std::size_t>::max() )
	{
		CloseHandle( file );
		SetLastError( ERROR_BAD_LENGTH );
		return false;
	}

	data.resize( static_cast<std::size_t>( size.QuadPart ) );
	std::size_t offset = 0;

	while ( offset < data.size() )
	{
		const DWORD wanted = static_cast<DWORD>( std::min<std::size_t>( data.size() - offset, static_cast<std::size_t>( MAXDWORD ) ) );
		DWORD received     = 0;

		if ( !ReadFile( file, data.data() + offset, wanted, &received, nullptr ) || received == 0 )
		{
			const DWORD error = GetLastError();
			CloseHandle( file );
			SetLastError( error == ERROR_SUCCESS ? ERROR_HANDLE_EOF : error );
			return false;
		}

		offset += received;
	}

	CloseHandle( file );
	return true;
}

static bool write_file( const std::wstring& path, const std::vector<std::uint8_t>& data )
{
	HANDLE file = CreateFileW( path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr );

	if ( file == INVALID_HANDLE_VALUE )
	{
		return false;
	}

	std::size_t offset = 0;
	bool ok            = true;

	while ( offset < data.size() )
	{
		const DWORD wanted = static_cast<DWORD>( std::min<std::size_t>( data.size() - offset, static_cast<std::size_t>( MAXDWORD ) ) );
		DWORD written      = 0;

		if ( !WriteFile( file, data.data() + offset, wanted, &written, nullptr ) || written == 0 )
		{
			ok = false;
			break;
		}

		offset += written;
	}

	if ( !CloseHandle( file ) )
	{
		ok = false;
	}
	return ok;
}

static bool make_temp_path( std::wstring& path )
{
	std::vector<wchar_t> directory( MAX_PATH + 1 );
	const DWORD length = GetTempPathW( static_cast<DWORD>( directory.size() ), directory.data() );

	if ( length == 0 || length >= directory.size() )
	{
		return false;
	}

	std::vector<wchar_t> filename( MAX_PATH + 1 );
	if ( !GetTempFileNameW( directory.data(), L"kxt", 0, filename.data() ) )
	{
		return false;
	}

	path.assign( filename.data() );
	return true;
}

static bool raw_nt_headers( std::vector<std::uint8_t>& data, IMAGE_NT_HEADERS64*& nt, IMAGE_SECTION_HEADER*& first_section )
{
	if ( data.size() < sizeof( IMAGE_DOS_HEADER ) )
	{
		return false;
	}

	auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>( data.data() );
	if ( dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 )
	{
		return false;
	}

	const std::size_t nt_offset  = static_cast<std::size_t>( dos->e_lfanew );
	const std::size_t fixed_size = sizeof( DWORD ) + sizeof( IMAGE_FILE_HEADER );

	if ( nt_offset > data.size() || fixed_size > data.size() - nt_offset )
	{
		return false;
	}

	nt = reinterpret_cast<IMAGE_NT_HEADERS64*>( data.data() + nt_offset );
	if ( nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || nt->FileHeader.SizeOfOptionalHeader < sizeof( IMAGE_OPTIONAL_HEADER64 ) )
	{
		return false;
	}

	const std::size_t headers_size = fixed_size + nt->FileHeader.SizeOfOptionalHeader;
	if ( headers_size > data.size() - nt_offset || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC )
	{
		return false;
	}

	auto* sections                    = reinterpret_cast<IMAGE_SECTION_HEADER*>( data.data() + nt_offset + headers_size );
	const std::size_t sections_offset = reinterpret_cast<std::uint8_t*>( sections ) - data.data();
	const std::size_t section_count   = nt->FileHeader.NumberOfSections;

	if ( sections_offset > data.size() || section_count > ( data.size() - sections_offset ) / sizeof( IMAGE_SECTION_HEADER ) )
	{
		return false;
	}

	first_section = sections;
	return true;
}

static bool section_raw_range( const std::vector<std::uint8_t>& data, const IMAGE_SECTION_HEADER& section, std::size_t& offset, std::size_t& size )
{
	offset = section.PointerToRawData;
	size   = section.SizeOfRawData;
	return offset <= data.size() && size <= data.size() - offset;
}

static bool patch_exe_for_loadlibrary( std::vector<std::uint8_t>& data, std::size_t& image_size, DWORD& loader_stub_rva, bool& was_dll )
{
	IMAGE_NT_HEADERS64* nt         = nullptr;
	IMAGE_SECTION_HEADER* sections = nullptr;
	if ( !raw_nt_headers( data, nt, sections ) )
	{
		SetLastError( ERROR_BAD_EXE_FORMAT );
		return false;
	}

	image_size      = nt->OptionalHeader.SizeOfImage;
	loader_stub_rva = nt->OptionalHeader.AddressOfEntryPoint;
	was_dll         = ( nt->FileHeader.Characteristics & IMAGE_FILE_DLL ) != 0;

	if ( was_dll )
	{
		return true;
	}

	if ( ( nt->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED ) != 0 || nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC ||
		 nt->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_BASERELOC ].VirtualAddress == 0 || nt->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_BASERELOC ].Size == 0 )
	{
		SetLastError( ERROR_BAD_EXE_FORMAT );
		return false;
	}

	static constexpr std::uint8_t return_true_stub[] = {
		0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
	};

	std::size_t stub_file_offset = std::numeric_limits<std::size_t>::max();

	for ( WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i )
	{
		const IMAGE_SECTION_HEADER& section = sections[ i ];
		if ( ( section.Characteristics & IMAGE_SCN_MEM_EXECUTE ) == 0 )
		{
			continue;
		}

		std::size_t raw_offset = 0;
		std::size_t raw_size   = 0;
		if ( !section_raw_range( data, section, raw_offset, raw_size ) || raw_size < sizeof( return_true_stub ) )
		{
			continue;
		}

		const auto begin = data.begin() + raw_offset;
		const auto end   = begin + raw_size;
		const auto found = std::search( begin, end, std::begin( return_true_stub ), std::end( return_true_stub ) );

		if ( found != end )
		{
			stub_file_offset = static_cast<std::size_t>( found - data.begin() );
			loader_stub_rva  = section.VirtualAddress + static_cast<DWORD>( stub_file_offset - raw_offset );
			break;
		}
	}

	if ( stub_file_offset == std::numeric_limits<std::size_t>::max() )
	{
		for ( WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i )
		{
			const IMAGE_SECTION_HEADER& section = sections[ i ];
			if ( ( section.Characteristics & IMAGE_SCN_MEM_EXECUTE ) == 0 )
			{
				continue;
			}

			std::size_t raw_offset = 0;
			std::size_t raw_size   = 0;
			if ( !section_raw_range( data, section, raw_offset, raw_size ) || raw_size < sizeof( return_true_stub ) )
			{
				continue;
			}

			std::size_t padding_start = raw_size;
			while ( padding_start != 0 )
			{
				const std::uint8_t byte = data[ raw_offset + padding_start - 1 ];
				if ( byte != 0x00 && byte != 0xCC )
				{
					break;
				}
				--padding_start;
			}

			if ( raw_size - padding_start >= sizeof( return_true_stub ) )
			{
				stub_file_offset = raw_offset + padding_start;
				loader_stub_rva  = section.VirtualAddress + static_cast<DWORD>( padding_start );
				std::copy( std::begin( return_true_stub ), std::end( return_true_stub ), data.begin() + stub_file_offset );
				break;
			}
		}
	}

	if ( stub_file_offset == std::numeric_limits<std::size_t>::max() )
	{
		SetLastError( ERROR_INSUFFICIENT_BUFFER );
		return false;
	}

	nt->FileHeader.Characteristics |= IMAGE_FILE_DLL;
	nt->OptionalHeader.AddressOfEntryPoint = loader_stub_rva;
	nt->OptionalHeader.CheckSum            = 0;
	return true;
}

static bool prepare_image( const wchar_t* input, PreparedImage& output )
{
	if ( !get_full_path( input, output.load_path ) )
	{
		return false;
	}

	std::vector<std::uint8_t> data;
	if ( !read_file( output.load_path, data ) )
	{
		return false;
	}

	DWORD loader_stub_rva = 0;
	bool was_dll          = false;
	if ( !patch_exe_for_loadlibrary( data, output.image_size, loader_stub_rva, was_dll ) )
	{
		return false;
	}

	if ( was_dll )
	{
		return true;
	}

	if ( !make_temp_path( output.temporary_path ) )
	{
		return false;
	}

	if ( !write_file( output.temporary_path, data ) )
	{
		const DWORD error = GetLastError();
		DeleteFileW( output.temporary_path.c_str() );
		output.temporary_path.clear();
		SetLastError( error );
		return false;
	}

	output.load_path = output.temporary_path;

	return true;
}

static bool parse_address( const wchar_t* text, std::uintptr_t& value )
{
	if ( !text || !*text || *text == L'-' )
	{
		return false;
	}

	wchar_t* end                    = nullptr;
	errno                           = 0;
	const unsigned long long parsed = std::wcstoull( text, &end, 0 );
	if ( errno == ERANGE || end == text || *end != L'\0' )
	{
		return false;
	}

	value = static_cast<std::uintptr_t>( parsed );
	return static_cast<unsigned long long>( value ) == parsed;
}

static bool valid_rva( const PreparedImage& image, std::uintptr_t rva ) { return rva < image.image_size; }

using target_fn = std::uint64_t ( * )( void*, void* );

static DWORD call_target_safely( target_fn function, void* arg1, void* arg2 )
{
	__try
	{
		function( arg1, arg2 );
		return ERROR_SUCCESS;
	}
	__except ( EXCEPTION_EXECUTE_HANDLER )
	{
		return GetExceptionCode();
	}
}

static bool is_executable_address( const void* address )
{
	MEMORY_BASIC_INFORMATION memory{};
	if ( VirtualQuery( address, &memory, sizeof( memory ) ) != sizeof( memory ) || memory.State != MEM_COMMIT || ( memory.Protect & ( PAGE_GUARD | PAGE_NOACCESS ) ) != 0 )
	{
		return false;
	}

	const DWORD protection = memory.Protect & 0xff;
	return protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ || protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
}

enum class RegisterId
{
	rax,
	rbx,
	rcx,
	rdx,
	rsi,
	rdi,
	rbp,
	rsp,
	r8,
	r9,
	r10,
	r11,
	r12,
	r13,
	r14,
	r15,
	rip,
	rflags,
};

static RegisterId g_register_a = RegisterId::rax;
static RegisterId g_register_b = RegisterId::rax;

static bool parse_register( const wchar_t* name, RegisterId& id )
{
	struct RegisterName
	{
		const wchar_t* name;
		RegisterId id;
	};

	static constexpr RegisterName names[] = {
		{ L"rax", RegisterId::rax }, { L"rbx", RegisterId::rbx }, { L"rcx", RegisterId::rcx }, { L"rdx", RegisterId::rdx },       { L"rsi", RegisterId::rsi },       { L"rdi", RegisterId::rdi }, { L"rbp", RegisterId::rbp },
		{ L"rsp", RegisterId::rsp }, { L"r8", RegisterId::r8 },   { L"r9", RegisterId::r9 },   { L"r10", RegisterId::r10 },       { L"r11", RegisterId::r11 },       { L"r12", RegisterId::r12 }, { L"r13", RegisterId::r13 },
		{ L"r14", RegisterId::r14 }, { L"r15", RegisterId::r15 }, { L"rip", RegisterId::rip }, { L"rflags", RegisterId::rflags }, { L"eflags", RegisterId::rflags },
	};

	for ( const RegisterName& candidate : names )
	{
		if ( _wcsicmp( name, candidate.name ) == 0 )
		{
			id = candidate.id;
			return true;
		}
	}

	return false;
}

static std::uint64_t read_register( const CONTEXT& context, RegisterId id )
{
	switch ( id )
	{
		case RegisterId::rax:
			return context.Rax;
		case RegisterId::rbx:
			return context.Rbx;
		case RegisterId::rcx:
			return context.Rcx;
		case RegisterId::rdx:
			return context.Rdx;
		case RegisterId::rsi:
			return context.Rsi;
		case RegisterId::rdi:
			return context.Rdi;
		case RegisterId::rbp:
			return context.Rbp;
		case RegisterId::rsp:
			return context.Rsp;
		case RegisterId::r8:
			return context.R8;
		case RegisterId::r9:
			return context.R9;
		case RegisterId::r10:
			return context.R10;
		case RegisterId::r11:
			return context.R11;
		case RegisterId::r12:
			return context.R12;
		case RegisterId::r13:
			return context.R13;
		case RegisterId::r14:
			return context.R14;
		case RegisterId::r15:
			return context.R15;
		case RegisterId::rip:
			return context.Rip;
		case RegisterId::rflags:
			return context.EFlags;
	}

	return 0;
}

struct TracePair
{
	std::uint64_t a;
	std::uint64_t b;
};

static TracePair g_trace[ MAX_TRACE ];
static std::size_t g_trace_n = 0;

static std::uint8_t* g_bp                   = nullptr;
static std::uint8_t g_original_byte         = 0;
static thread_local bool g_rearm_after_step = false;

static bool patch_byte( std::uint8_t value )
{
	DWORD old_protect = 0;

	if ( !VirtualProtect( g_bp, 1, PAGE_EXECUTE_READWRITE, &old_protect ) )
	{
		return false;
	}

	*g_bp = value;
	FlushInstructionCache( GetCurrentProcess(), g_bp, 1 );

	DWORD ignored = 0;
	VirtualProtect( g_bp, 1, old_protect, &ignored );
	return true;
}

static LONG CALLBACK veh( EXCEPTION_POINTERS* ep )
{
	const DWORD code = ep->ExceptionRecord->ExceptionCode;
	CONTEXT* ctx     = ep->ContextRecord;

	if ( code == EXCEPTION_BREAKPOINT && ep->ExceptionRecord->ExceptionAddress == g_bp )
	{
		if ( g_trace_n < MAX_TRACE )
		{
			g_trace[ g_trace_n++ ] = {
				read_register( *ctx, g_register_a ),
				read_register( *ctx, g_register_b ),
			};
		}

		if ( !patch_byte( g_original_byte ) )
		{
			return EXCEPTION_CONTINUE_SEARCH;
		}

		ctx->Rip = reinterpret_cast<DWORD64>( g_bp );
		ctx->EFlags |= 0x100;
		g_rearm_after_step = true;

		return EXCEPTION_CONTINUE_EXECUTION;
	}

	if ( code == EXCEPTION_SINGLE_STEP && g_rearm_after_step )
	{
		if ( !patch_byte( 0xCC ) )
		{
			return EXCEPTION_CONTINUE_SEARCH;
		}

		ctx->EFlags &= ~0x100u;
		g_rearm_after_step = false;

		return EXCEPTION_CONTINUE_EXECUTION;
	}

	return EXCEPTION_CONTINUE_SEARCH;
}

static std::string bits_to_hex( const std::string& bits )
{
	if ( bits.empty() )
		return "0";

	std::string out;
	out.reserve( ( bits.size() + 3 ) / 4 );

	std::size_t i     = 0;
	std::size_t first = bits.size() % 4;
	if ( first == 0 )
		first = 4;

	auto emit_nibble = [ & ]( std::size_t count ) {
		unsigned v = 0;

		for ( std::size_t j = 0; j < count; ++j )
			v = ( v << 1 ) | static_cast<unsigned>( bits[ i++ ] - '0' );

		out.push_back( "0123456789abcdef"[ v ] );
	};

	emit_nibble( first );

	while ( i < bits.size() )
		emit_nibble( 4 );

	return out;
}

static bool decode_trace()
{
	const std::size_t block_count = g_trace_n / WORDS_PER_BLOCK;

	if ( block_count < 2 )
	{
		std::fprintf( stderr, "not enough Montgomery blocks\n" );
		return false;
	}

	auto first_pair = []( std::size_t block ) -> const TracePair& { return g_trace[ block * WORDS_PER_BLOCK ]; };

	const std::uint64_t skip_base = first_pair( 0 ).a;

	std::size_t exp_start = 0;
	while ( exp_start < block_count && first_pair( exp_start ).a == skip_base )
	{
		++exp_start;
	}

	if ( exp_start == block_count )
	{
		std::fprintf( stderr, "could not find exponentiation region\n" );
		return false;
	}

	const TracePair first = first_pair( exp_start );

	if ( first.a != first.b )
	{
		std::fprintf( stderr, "first operation after setup is not a square: %llX %llX\n", static_cast<unsigned long long>( first.a ), static_cast<unsigned long long>( first.b ) );
		return false;
	}

	const std::uint64_t mont_base = first.a;

	std::vector<char> ops;
	ops.reserve( block_count - exp_start );

	for ( std::size_t block = exp_start; block < block_count; ++block )
	{
		const TracePair t = first_pair( block );

		if ( t.a == t.b )
		{
			ops.push_back( 'S' );
			continue;
		}

		if ( t.a == mont_base )
		{
			ops.push_back( 'M' );
			continue;
		}

		break;
	}

	std::string bits = "1";
	bits.reserve( ops.size() + 1 );

	std::size_t i = 0;

	while ( i < ops.size() )
	{
		if ( ops[ i ] != 'S' )
		{
			std::fprintf( stderr, "invalid operation sequence at %zu: expected S, got %c\n", i, ops[ i ] );
			return false;
		}

		if ( i + 1 < ops.size() && ops[ i + 1 ] == 'M' )
		{
			bits.push_back( '1' );
			i += 2;
		}
		else
		{
			bits.push_back( '0' );
			++i;
		}
	}

	const std::string exponent_hex = bits_to_hex( bits );
	std::printf( "bit length  : %zu\n", bits.size() );
	std::printf( "exponent:\n%s\n", exponent_hex.c_str() );

	return true;
}

static void print_usage( const wchar_t* program )
{
	std::fwprintf( stderr,
				   L"usage: %ls IMAGE CALL_RVA HIT_RVA REG_A REG_B\n"
				   L"example: %ls ClipUp_weird.exe 0x49608 0x62793 rdx r13\n"
				   L"registers: rax rbx rcx rdx rsi rdi rbp rsp r8-r15 rip rflags\n",
				   program, program );
}

int wmain( int argc, wchar_t** argv )
{
#if !defined( _M_X64 ) && !defined( __x86_64__ )
	#error This program requires an x64 build.
#endif

	if ( argc != 6 )
	{
		print_usage( argv[ 0 ] );
		return 2;
	}

	const wchar_t* image_path = argv[ 1 ];
	std::uintptr_t call_rva   = 0;
	std::uintptr_t hit_rva    = 0;

	if ( !parse_address( argv[ 2 ], call_rva ) || !parse_address( argv[ 3 ], hit_rva ) )
	{
		std::fprintf( stderr, "call RVA and hit RVA must be integers\n" );
		print_usage( argv[ 0 ] );
		return 2;
	}

	if ( !parse_register( argv[ 4 ], g_register_a ) || !parse_register( argv[ 5 ], g_register_b ) )
	{
		std::fprintf( stderr, "unsupported register name\n" );
		print_usage( argv[ 0 ] );
		return 2;
	}

	PreparedImage prepared;
	if ( !prepare_image( image_path, prepared ) )
	{
		std::fprintf( stderr, "failed to prepare PE image for LoadLibrary: %lu\n", GetLastError() );
		return 1;
	}

	if ( !valid_rva( prepared, call_rva ) || !valid_rva( prepared, hit_rva ) )
	{
		std::fprintf( stderr, "call or hit RVA is outside the PE image\n" );
		return 1;
	}

	HMODULE module = LoadLibraryW( prepared.load_path.c_str() );
	if ( !module )
	{
		std::fwprintf( stderr, L"LoadLibraryW('%ls') failed: %lu\n", prepared.load_path.c_str(), GetLastError() );
		return 1;
	}

	const auto base      = reinterpret_cast<std::uintptr_t>( module );
	const auto call_addr = base + call_rva;
	const auto hit_addr  = base + hit_rva;

	if ( !is_executable_address( reinterpret_cast<void*>( call_addr ) ) || !is_executable_address( reinterpret_cast<void*>( hit_addr ) ) )
	{
		std::fprintf( stderr, "call and hit addresses must be in mapped executable pages\n" );
		FreeLibrary( module );
		return 1;
	}

	g_bp            = reinterpret_cast<std::uint8_t*>( hit_addr );
	g_original_byte = *g_bp;

	if ( g_original_byte == 0xCC )
	{
		std::fprintf( stderr, "hit address already contains INT3\n" );
		FreeLibrary( module );
		return 1;
	}

	PVOID handler = AddVectoredExceptionHandler( 1, veh );
	if ( !handler )
	{
		std::fprintf( stderr, "AddVectoredExceptionHandler failed: %lu\n", GetLastError() );
		FreeLibrary( module );
		return 1;
	}

	if ( !patch_byte( 0xCC ) )
	{
		std::fprintf( stderr, "failed to install breakpoint: %lu\n", GetLastError() );
		RemoveVectoredExceptionHandler( handler );
		FreeLibrary( module );
		return 1;
	}

	std::uint8_t arg1[ 256 ] = { 0xff };

	auto fn                      = reinterpret_cast<target_fn>( call_addr );
	const DWORD target_exception = call_target_safely( fn, arg1, arg1 );

	patch_byte( g_original_byte );
	RemoveVectoredExceptionHandler( handler );

	bool ok = true;
	if ( target_exception != ERROR_SUCCESS )
	{
		std::fprintf( stderr, "target raised exception 0x%08lX\n", target_exception );
		ok = false;
	}
	if ( !decode_trace() )
	{
		ok = false;
	}

	FreeLibrary( module );
	return ok ? 0 : 1;
}
