# Rust-Run: Advanced Shellcode Execution Framework

A sophisticated and highly optimized utility for executing encoded shellcode through multiple advanced obfuscation and evasion techniques, including dictionary-based encoding and runtime function decoding.

## 🎯 Key Features

### Dictionary-Encoded Functions System
- **Function Obfuscation**: Critical functions stored as French dictionary words
- **Runtime Decoding**: Functions decoded only during execution
- **Static Analysis Evasion**: Function logic completely hidden from static analysis
- **Natural Language Appearance**: Encoded functions appear as innocent French text

### Advanced Evasion Techniques
- **Enhanced Environment Detection**: Multi-layered sandbox detection
- **Timing Randomization**: Variable delays to break behavioral patterns
- **HTTP Randomization**: Variable User-Agent strings mimicking real browsers
- **String Obfuscation**: XOR-encoded URLs constructed at runtime
- **Indirect Syscalls**: Direct syscall execution bypassing API monitoring

### Execution Methods
- **Early Bird Injection**: Advanced process injection for maximum stealth
- **Enhanced Threading**: Network-compatible threaded execution
- **Memory Protection**: Two-phase memory allocation with optimal protection
- **Fallback Systems**: Multiple execution paths for maximum reliability

## 📁 Project Structure

```
rust-run/
├── src/                          # Source code
│   └── main.rs                   # Main application
├── data/                         # Encoded data files
│   ├── fr-load.txt              # Dictionary-encoded functions
│   └── fr-payload.txt           # Main encoded payload
├── tools/                        # Utility tools
│   ├── encoders/                 # Encoding utilities
│   │   ├── function-encoder.py   # Function dictionary encoder
│   │   ├── fr-encoder.py         # French dictionary encoder
│   │   ├── es-encoder.py         # Spanish dictionary encoder
│   │   ├── url-encoder.py        # URL obfuscation encoder
│   │   └── update_payload.py     # Payload update utility
│   └── tests/                    # Test files and sample data
├── docs/                         # Comprehensive documentation
│   ├── README.md                 # Documentation index
│   ├── MODIFICATION-SUMMARY.md   # Recent changes summary
│   ├── README-Dictionary-Functions.md # Dictionary system guide
│   └── [detailed technical docs]
├── build/                        # Compiled executables
├── functions/                    # Legacy function storage
├── simple_decoder/               # Simplified decoder implementation
└── target/                       # Rust build artifacts
```

## 🚀 Quick Start

### Prerequisites
- Rust 1.67.0 or higher
- Windows operating system (primary target)
- Python 3.x (for encoder utilities)

### Building

#### Windows
```bash
./build.bat
```

#### Unix-based Systems
```bash
./build.sh
```

### Basic Usage

1. **Encode functions** (if needed):
```bash
cd tools/encoders
./function-encoder.py encode -i ../../src/main.rs -o ../../data/fr-load.txt
```

2. **Build the project**:
```bash
cargo build --release
```

3. **Execute**:
```bash
./target/release/rust-run.exe
```

## 🔒 Dictionary-Encoded Functions System

### Overview
The revolutionary dictionary encoding system stores critical function implementations as French dictionary words, making them completely invisible to static analysis while maintaining full runtime functionality.

### Encoded Functions
- `allocate_legitimate_memory` - Advanced memory allocation with heap/VirtualAlloc fallback
- `comprehensive_environment_check` - Multi-indicator sandbox detection
- `timing_analysis_check` - Sleep-based timing analysis detection
- `random_sleep` - Enhanced sleep with variance and chunking
- `check_cpu_cores` - Single-core system detection
- `check_memory_characteristics` - Low-memory environment detection
- `check_process_environment` - Suspicious process environment detection
- `check_registry_artifacts` - Registry-based sandbox detection

### Security Benefits
- ✅ **Complete Static Analysis Evasion**: Function logic stored as innocent text
- ✅ **Runtime-Only Execution**: Malicious code only exists during execution
- ✅ **Natural Language Obfuscation**: Appears as French dictionary text
- ✅ **Function Boundary Elimination**: Unified execution through decoder

### Usage Example
```rust
// Functions automatically route through encoded execution
if comprehensive_environment_check() {
    return; // Exit if suspicious environment detected
}

// All function calls remain identical - complete API compatibility
random_sleep(1000, 25);
```

## 🛠 Development Workflow

### Adding New Encoded Functions

1. **Write the function** in `src/main.rs`
2. **Add to encoder mappings** in `tools/encoders/function-encoder.py`
3. **Encode the function**:
```bash
cd tools/encoders
./function-encoder.py encode -i ../../src/main.rs -o ../../data/fr-load.txt
```
4. **Add proxy function** in main.rs to call encoded version

### Testing Encoded Functions
```bash
cd tools/encoders
./function-encoder.py decode -i ../../data/fr-load.txt -f function_name
```

## 🔧 Advanced Configuration

### Environment Variables
- `RUST_LOG=debug` - Enable detailed execution logging

### Build Profiles
- **Debug**: Full logging and debugging symbols
- **Release**: Optimized with LTO and symbol stripping

### Custom Encoders and Decoders
Multiple encoder/decoder utilities available in `tools/encoders/`:

**Encoders**:
- `function-encoder.py` - Main function encoding system
- `fr-encoder.py` - French dictionary payload encoding  
- `es-encoder.py` - Spanish dictionary encoding
- `url-encoder.py` - URL obfuscation encoding

**Decoders** (for debugging and analysis):
- `fr-decoder.py` - French dictionary payload decoder with analysis
- `es-decoder.py` - Spanish dictionary payload decoder with analysis

## 🛡 Security Features

### Anti-Analysis
- **Multi-layered Environment Detection**: CPU cores, memory size, timing analysis
- **Randomized Execution**: Variable delays and timing patterns
- **String Obfuscation**: Runtime construction of sensitive strings
- **Generic Error Messages**: Minimal information leakage

### Execution Stealth
- **Indirect Syscalls**: Direct syscall execution bypassing API hooks
- **Process Injection**: Early Bird APC injection into legitimate processes
- **Memory Management**: Optimal memory protection and cleanup
- **Thread Safety**: Multi-threaded execution with proper synchronization

### Network Compatibility
- **Enhanced Threading**: Network-compatible execution paths
- **HTTP Randomization**: Realistic browser behavior simulation
- **Connection Handling**: Proper network connection management

## 📊 Performance Optimizations

### Memory Management
- **16-byte Memory Alignment**: Optimal cache performance
- **Two-phase Allocation**: RW → Execute-only protection
- **Integrity Verification**: Checksum-based corruption detection
- **Automatic Cleanup**: Proper memory release on exit

### Dictionary Decoding
- **HashMap Lookups**: O(1) dictionary access
- **Fuzzy Matching**: Typo/variation recovery
- **Multiple Fallbacks**: Numeric, positional, hash-based recovery
- **Performance Caching**: Decoded function caching

## 🔍 Debugging and Testing

### Debug Mode
```bash
RUST_LOG=debug ./target/debug/rust-run
```

### Function Testing
```bash
cd tools/tests
# Various test payloads and samples available
```

### Verification
```bash
# Verify function encoding/decoding
cd tools/encoders
./function-encoder.py decode -i ../../data/fr-load.txt
```

## 📚 Documentation

Comprehensive documentation available in `docs/`:

### Core Documentation
- `README.md` - Documentation index and overview
- `MODIFICATION-SUMMARY.md` - Recent changes and improvements
- `README-Dictionary-Functions.md` - Dictionary system detailed guide

### Technical Documentation
- `01-architecture-overview.md` - System architecture
- `02-dictionary-decoder.md` - Dictionary encoding system
- `03-early-bird-injection.md` - Process injection techniques
- `04-memory-management.md` - Memory handling and protection
- `05-anti-analysis.md` - Evasion techniques

### Implementation Guides
- `DECODER_IMPROVEMENTS.md` - Decoder enhancements
- `EARLY_BIRD_IMPLEMENTATION.md` - Injection implementation
- `THREAD_SAFETY_CORRECTIONS.md` - Threading improvements

## 🔄 Integration

### Tex1step Framework
Rust-Run integrates seamlessly with the Tex1step delivery framework:
```bash
# Build for Tex1step integration
RUSTFLAGS="-C strip=symbols -C target-feature=+crt-static" cargo build --release --target x86_64-pc-windows-gnu

# Copy to Tex1step
cp target/x86_64-pc-windows-gnu/release/rust-run.exe ../tex1step/payloads/
```

### Custom Payload Integration
- Embedded payload system eliminates network dependencies
- Dictionary-encoded functions provide maximum stealth
- Multiple execution methods ensure reliability

## 🚧 Recent Improvements (2025)

### Dictionary Encoding System
- ✅ Complete function obfuscation using French dictionary
- ✅ Runtime-only function decoding and execution
- ✅ 8 critical functions now completely hidden from static analysis
- ✅ Zero functional impact - perfect API compatibility

### Enhanced Evasion
- ✅ Multi-layered environment detection with higher thresholds
- ✅ Randomized timing throughout execution
- ✅ String obfuscation with runtime construction
- ✅ Enhanced error handling with generic messages

### Performance Optimizations
- ✅ HashMap-based dictionary lookups (O(1) performance)
- ✅ Function caching system for repeated calls
- ✅ Memory alignment and protection optimizations
- ✅ Multi-threaded execution with proper synchronization

## 📋 System Requirements

### Minimum Requirements
- **OS**: Windows 7/10/11 (primary), Linux/macOS (development)
- **Architecture**: x64
- **Memory**: 2MB+ available
- **Network**: Optional (embedded payloads supported)

### Dependencies
```toml
reqwest = "0.11"        # HTTP client with TLS support
windows-sys = "0.48"    # Windows API bindings
rand = "0.8"           # Cryptographic randomization
```

## ⚠️ Disclaimer

This tool is designed for legitimate security testing, red team exercises, and educational purposes only. Users are responsible for ensuring compliance with all applicable laws and regulations. Unauthorized use is prohibited.

---

**Rust-Run** - *Advanced shellcode execution through sophisticated dictionary encoding and evasion techniques*
