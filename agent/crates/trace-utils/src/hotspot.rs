//! Out-of-process HotSpot JIT symbolization.
//!
//! The symbolizer discovers `libjvm.so`, reads HotSpot's exported VMStructs and
//! VMTypes tables, and follows the target JVM's CodeHeap metadata. It does not
//! load an agent into the target and does not create a perf map.
//!
//! A raw PC does not contain the sampled nmethod compile ID. The implementation
//! verifies a multi-field nmethod fingerprint before and after decoding, but
//! cannot detect address reuse that happened before this function was called.
//! Interpreter PCs likewise identify only the interpreter CodeBlob, not a
//! specific Method/BCI.

use std::{
    collections::HashMap,
    ffi::c_char,
    fmt::{self, Write as _},
    fs,
    io::{self, Read},
    mem::size_of,
    num::NonZeroUsize,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    ptr,
    sync::{Arc, Mutex},
};

use log::{debug, warn};
use lru::LruCache;
use object::{
    elf::{FileHeader64, PT_LOAD},
    read::elf::{FileHeader, ProgramHeader},
    Endianness, Object, ObjectSymbol,
};

use crate::remote_memory::RemoteMemory;

const MAX_INTROSPECTION_STRIDE: u64 = 256;
const MAX_INTROSPECTION_ENTRIES: usize = 1 << 17;
const MAX_CLASS_SIZE: usize = 64 * 1024;
const MAX_METADATA_SIZE: usize = 1024 * 1024;
const MAX_LINE_TABLE_SIZE: usize = 1024 * 1024;
const MAX_SYMBOL_SIZE: usize = 64 * 1024;
// Production libjvm.so files are normally a few tens of MiB. Leave ample room
// for vendor builds and symbols while keeping a target-controlled sparse file
// from forcing an effectively unbounded allocation in the agent.
const MAX_LIBJVM_ELF_SIZE: usize = 128 * 1024 * 1024;
const ELF_READ_CHUNK_SIZE: usize = 64 * 1024;
const MAX_INLINE_SCOPES: usize = 64;
const MAX_SEGMAP_LOOKUPS: usize = 12;
const LINE_READER_CHUNK_SIZE: usize = 256;
const REMOTE_READ_PAGE_SIZE: usize = 4096;
const CONST_METHOD_HAS_LINE_NUMBER_TABLE: u8 = 1;
// Bound every target JVM independently. A JitEntry owns all Method/Symbol data
// derived from one nmethod generation, so evicting it releases the generation
// atomically and cannot leave address-keyed metadata behind.
const MAX_JIT_CACHE_ENTRIES: usize = 4096;
const MAX_JIT_CACHE_BYTES: usize = 64 * 1024 * 1024;
// Account conservatively for one LRU node, its hash-table bucket and allocator
// metadata. This remains an estimate because allocator fragmentation is not
// observable here; MAX_JIT_CACHE_BYTES is not an RSS guarantee.
const LRU_ENTRY_OVERHEAD: usize = 16 * size_of::<usize>();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HotspotJitCacheStats {
    pub entries: u64,
    /// Bytes charged against the JIT caches' eviction budgets.
    pub budget_bytes: u64,
}

static JIT_CACHE_TOTALS: Mutex<HotspotJitCacheStats> = Mutex::new(HotspotJitCacheStats {
    entries: 0,
    budget_bytes: 0,
});

pub fn hotspot_jit_cache_stats() -> HotspotJitCacheStats {
    *JIT_CACHE_TOTALS.lock().unwrap()
}

impl HotspotJitCacheStats {
    fn publish(&mut self, current: Self) {
        if *self == current {
            return;
        }

        let mut totals = JIT_CACHE_TOTALS.lock().unwrap();
        totals.entries = totals.entries - self.entries + current.entries;
        totals.budget_bytes = totals.budget_bytes - self.budget_bytes + current.budget_bytes;
        *self = current;
    }
}

/// Maximum bytes, including the trailing NUL, returned for a Java method name.
pub const HOTSPOT_SYMBOL_NAME_CAPACITY: usize = 512;
/// Maximum bytes, including the trailing NUL, returned for a source file name.
pub const HOTSPOT_SOURCE_FILE_CAPACITY: usize = 256;

/// Result status returned by [`hotspot_symbolize_pc`].
#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HotspotSymbolizeStatus {
    Success = 0,
    InvalidArgument = -1,
    TargetUnavailable = -2,
    UnsupportedJvm = -3,
    PcOutsideCodeCache = -4,
    CodeBlobNotFound = -5,
    JitDataChanged = -6,
    BufferTooSmall = -7,
    InternalError = -8,
}

/// One logical Java/JVM frame produced from a physical HotSpot PC.
///
/// `hotspot_symbolize_pc` returns inlined frames from innermost to outermost.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HotspotSymbolFrame {
    pub function_name: [u8; HOTSPOT_SYMBOL_NAME_CAPACITY],
    pub source_file: [u8; HOTSPOT_SOURCE_FILE_CAPACITY],
    pub source_line: u32,
    pub bytecode_index: u32,
}

impl Default for HotspotSymbolFrame {
    fn default() -> Self {
        Self {
            function_name: [0; HOTSPOT_SYMBOL_NAME_CAPACITY],
            source_file: [0; HOTSPOT_SOURCE_FILE_CAPACITY],
            source_line: 0,
            bytecode_index: 0,
        }
    }
}

impl HotspotSymbolFrame {
    fn from_frame(frame: &SymbolFrame) -> Self {
        let mut result = Self::default();
        copy_c_string(&mut result.function_name, frame.function_name.as_ref());
        copy_c_string(&mut result.source_file, frame.source_file.as_ref());
        result.source_line = frame.source_line;
        result.bytecode_index = frame.bytecode_index;
        result
    }
}

fn copy_c_string(destination: &mut [u8], source: &str) {
    if destination.is_empty() {
        return;
    }

    // The C ABI carries strings as fixed NUL-terminated arrays and has no
    // separate length. Modified UTF-8 can legally decode C0 80 to U+0000, so
    // copying the Rust string verbatim would make C's strlen() discard the
    // remainder of the Java symbol. Escape both NUL and the escape character
    // to keep this boundary encoding unambiguous:
    //
    //   U+0000       -> \0
    //   literal "\0" -> \\0
    //
    // Copy one complete encoded unit at a time so truncation cannot split an
    // escape sequence or a UTF-8 character.
    let mut offset = 0;
    for character in source.chars() {
        let mut utf8 = [0; 4];
        let encoded = match character {
            '\0' => &b"\\0"[..],
            '\\' => &b"\\\\"[..],
            _ => character.encode_utf8(&mut utf8).as_bytes(),
        };
        if offset + encoded.len() >= destination.len() {
            break;
        }
        destination[offset..offset + encoded.len()].copy_from_slice(encoded);
        offset += encoded.len();
    }
    destination[offset] = 0;
}

fn c_string_required_capacity(source: &str) -> u32 {
    let encoded_length = source.chars().fold(0usize, |length, character| {
        length.saturating_add(match character {
            '\0' | '\\' => 2,
            _ => character.len_utf8(),
        })
    });
    encoded_length.saturating_add(1).min(u32::MAX as usize) as u32
}

fn write_last_error(output: Option<&mut [u8]>, error: &str) -> u32 {
    let required = c_string_required_capacity(error);
    if let Some(output) = output {
        copy_c_string(output, error);
    }
    required
}

#[derive(Debug)]
struct HotspotError {
    status: HotspotSymbolizeStatus,
    message: String,
    symbol_decode_error: bool,
}

impl HotspotError {
    fn new(status: HotspotSymbolizeStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            symbol_decode_error: false,
        }
    }

    fn target(message: impl Into<String>) -> Self {
        Self::new(HotspotSymbolizeStatus::TargetUnavailable, message)
    }

    fn unsupported(message: impl Into<String>) -> Self {
        Self::new(HotspotSymbolizeStatus::UnsupportedJvm, message)
    }

    fn invalid_data(message: impl Into<String>) -> Self {
        Self::new(HotspotSymbolizeStatus::CodeBlobNotFound, message)
    }

    fn symbol_decode(message: impl Into<String>) -> Self {
        let mut error = Self::invalid_data(message);
        error.symbol_decode_error = true;
        error
    }
}

impl fmt::Display for HotspotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

type Result<T> = std::result::Result<T, HotspotError>;

// HotSpot Symbols preserve the Modified UTF-8 bytes stored in class-file
// CONSTANT_Utf8 entries. Decode to UTF-16 code units first because a
// supplementary character is represented by two separately encoded surrogate
// code units rather than one standard UTF-8 four-byte sequence.
fn decode_hotspot_symbol(bytes: &[u8]) -> Result<String> {
    let mut units = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let first = bytes[index];
        let (unit, width) = match first {
            0x01..=0x7f => (first as u16, 1),
            0xc0..=0xdf => {
                let second = modified_utf8_continuation(bytes, index + 1)?;
                let value = (((first & 0x1f) as u16) << 6) | ((second & 0x3f) as u16);
                if value != 0 && value < 0x80 {
                    return Err(HotspotError::symbol_decode(format!(
                        "overlong HotSpot Symbol Modified UTF-8 sequence at byte {index}"
                    )));
                }
                (value, 2)
            }
            0xe0..=0xef => {
                let second = modified_utf8_continuation(bytes, index + 1)?;
                let third = modified_utf8_continuation(bytes, index + 2)?;
                let value = (((first & 0x0f) as u16) << 12)
                    | (((second & 0x3f) as u16) << 6)
                    | ((third & 0x3f) as u16);
                if value < 0x800 {
                    return Err(HotspotError::symbol_decode(format!(
                        "overlong HotSpot Symbol Modified UTF-8 sequence at byte {index}"
                    )));
                }
                (value, 3)
            }
            0 => {
                return Err(HotspotError::symbol_decode(format!(
                    "raw NUL in HotSpot Symbol Modified UTF-8 at byte {index}"
                )));
            }
            _ => {
                return Err(HotspotError::symbol_decode(format!(
                    "invalid HotSpot Symbol Modified UTF-8 leading byte {first:#x} at byte {index}"
                )));
            }
        };
        units.push(unit);
        index += width;
    }

    // Class files store Modified UTF-8 as UTF-16 code units and permit isolated
    // surrogates. Rust strings cannot contain those code points, so preserve
    // them deterministically as an ASCII escape while still combining valid
    // surrogate pairs into the corresponding supplementary character.
    let mut decoded = String::with_capacity(bytes.len());
    for character in char::decode_utf16(units) {
        match character {
            Ok(character) => decoded.push(character),
            Err(error) => {
                write!(decoded, "\\u{:04X}", error.unpaired_surrogate()).map_err(|_| {
                    HotspotError::symbol_decode("format isolated Modified UTF-8 surrogate")
                })?;
            }
        }
    }
    Ok(decoded)
}

fn modified_utf8_continuation(bytes: &[u8], index: usize) -> Result<u8> {
    let byte = bytes.get(index).copied().ok_or_else(|| {
        HotspotError::symbol_decode(format!(
            "truncated HotSpot Symbol Modified UTF-8 sequence at byte {index}"
        ))
    })?;
    if byte & 0xc0 != 0x80 {
        return Err(HotspotError::symbol_decode(format!(
            "invalid HotSpot Symbol Modified UTF-8 continuation byte {byte:#x} at byte {index}"
        )));
    }
    Ok(byte)
}

fn optional_source_file(symbol: Result<Arc<str>>) -> Result<Arc<str>> {
    match symbol {
        Ok(source_file) => Ok(source_file),
        // SourceFile is optional metadata. A malformed filename must not drop
        // the method or its inline frame, but target/read/generation failures
        // still propagate because they can invalidate the whole transaction.
        Err(error) if error.symbol_decode_error => {
            debug!("ignore invalid HotSpot SourceFile symbol: {error}");
            Ok(Arc::from(""))
        }
        Err(error) => Err(error),
    }
}

/// Opaque, thread-safe symbolizer handle owned by C.
pub struct HotspotPcSymbolizer {
    // CodeHeap reservations are fixed for the lifetime of this handle. Keep a
    // lock-free copy outside `inner` so native/JIT routing never waits behind
    // the comparatively slow cross-process symbolization transaction.
    code_heap_ranges: Box<[CodeHeapAddressRange]>,
    inner: Mutex<PcSymbolizer>,
    last_error: Mutex<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CodeHeapAddressRange {
    start: u64,
    end: u64,
}

impl CodeHeapAddressRange {
    fn contains(self, pc: u64) -> bool {
        pc >= self.start && pc < self.end
    }
}

/// Creates a symbolizer for `pid`. Returns NULL on failure.
#[no_mangle]
pub extern "C" fn hotspot_pc_symbolizer_create(pid: u32) -> *mut HotspotPcSymbolizer {
    let result = std::panic::catch_unwind(|| PcSymbolizer::new(pid));
    match result {
        Ok(Ok(symbolizer)) => {
            let code_heap_ranges = symbolizer.code_heap_ranges();
            Box::into_raw(Box::new(HotspotPcSymbolizer {
                code_heap_ranges,
                inner: Mutex::new(symbolizer),
                last_error: Mutex::new(String::new()),
            }))
        }
        Ok(Err(error)) => {
            warn!("failed to create HotSpot JIT symbolizer for PID {pid}: {error}");
            ptr::null_mut()
        }
        Err(_) => {
            warn!("panic while creating HotSpot JIT symbolizer for PID {pid}");
            ptr::null_mut()
        }
    }
}

/// Destroys a symbolizer created by [`hotspot_pc_symbolizer_create`]. NULL is allowed.
///
/// # Safety
///
/// A non-NULL pointer must have been returned by `hotspot_pc_symbolizer_create`
/// and must not have been destroyed previously or used concurrently.
#[no_mangle]
pub unsafe extern "C" fn hotspot_pc_symbolizer_destroy(symbolizer: *mut HotspotPcSymbolizer) {
    if symbolizer.is_null() {
        return;
    }
    drop(Box::from_raw(symbolizer));
}

/// Returns whether `pc` is inside one of the CodeHeap reservations captured
/// when the symbolizer was created.
///
/// This is a lock-free, allocation-free range test. It neither reads target
/// process memory nor claims that a live CodeBlob currently covers the PC.
///
/// # Safety
///
/// A non-NULL `symbolizer` must be a live handle returned by
/// [`hotspot_pc_symbolizer_create`] and must not be destroyed concurrently.
#[no_mangle]
pub unsafe extern "C" fn hotspot_pc_is_in_code_cache(
    symbolizer: *const HotspotPcSymbolizer,
    pc: u64,
) -> bool {
    if symbolizer.is_null() || pc == 0 {
        return false;
    }
    (*symbolizer)
        .code_heap_ranges
        .iter()
        .any(|range| range.contains(pc))
}

/// Resolves one instruction pointer to Java/JVM frames.
///
/// `frame_count` always receives the required number of frames when decoding
/// succeeds. Callers may first pass a NULL `frames` pointer with zero capacity
/// to query the required capacity. Frames are ordered innermost to outermost.
///
/// # Safety
///
/// `symbolizer` must be a live handle returned by the create function.
/// `frame_count` must be writable, and `frames` must reference `capacity`
/// writable elements unless capacity is zero.
#[no_mangle]
pub unsafe extern "C" fn hotspot_symbolize_pc(
    symbolizer: *mut HotspotPcSymbolizer,
    pc: u64,
    frames: *mut HotspotSymbolFrame,
    capacity: u32,
    frame_count: *mut u32,
) -> HotspotSymbolizeStatus {
    if symbolizer.is_null() || frame_count.is_null() || (capacity != 0 && frames.is_null()) {
        return HotspotSymbolizeStatus::InvalidArgument;
    }
    *frame_count = 0;

    let handle = &*symbolizer;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut inner = handle.inner.lock().map_err(|_| {
            HotspotError::new(
                HotspotSymbolizeStatus::InternalError,
                "HotSpot symbolizer lock is poisoned",
            )
        })?;
        // Publish after the transaction, when any entry temporarily taken from
        // the LRU has been put back or discarded.
        let symbolization = PublishJitCacheStatsOnDrop(&mut inner);
        symbolization.0.symbolize_pc(pc)
    }));

    match result {
        Ok(Ok(symbolized)) => {
            *frame_count = symbolized.len().min(u32::MAX as usize) as u32;
            if symbolized.len() > capacity as usize {
                set_last_error(handle, "HotSpot frame output buffer is too small");
                return HotspotSymbolizeStatus::BufferTooSmall;
            }
            for (index, frame) in symbolized.iter().enumerate() {
                frames
                    .add(index)
                    .write(HotspotSymbolFrame::from_frame(frame));
            }
            set_last_error(handle, "");
            HotspotSymbolizeStatus::Success
        }
        Ok(Err(error)) => {
            set_last_error(handle, &error.message);
            error.status
        }
        Err(_) => {
            set_last_error(handle, "panic while symbolizing HotSpot PC");
            HotspotSymbolizeStatus::InternalError
        }
    }
}

/// Copies the handle's last error into `buffer` and returns the required size,
/// including the trailing NUL. A NULL buffer with zero capacity is allowed.
///
/// # Safety
///
/// `symbolizer` must be a live handle. When capacity is nonzero, `buffer` must
/// reference at least `capacity` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hotspot_pc_symbolizer_last_error(
    symbolizer: *const HotspotPcSymbolizer,
    buffer: *mut c_char,
    capacity: u32,
) -> u32 {
    if symbolizer.is_null() || (capacity != 0 && buffer.is_null()) {
        return 0;
    }
    let handle = &*symbolizer;
    let Ok(error) = handle.last_error.lock() else {
        return 0;
    };
    if capacity == 0 {
        return write_last_error(None, &error);
    }
    let output = std::slice::from_raw_parts_mut(buffer.cast::<u8>(), capacity as usize);
    write_last_error(Some(output), &error)
}

fn set_last_error(symbolizer: &HotspotPcSymbolizer, message: &str) {
    if let Ok(mut error) = symbolizer.last_error.lock() {
        message.clone_into(&mut error);
    }
}

#[derive(Clone, Debug)]
struct SymbolFrame {
    function_name: Arc<str>,
    source_file: Arc<str>,
    source_line: u32,
    bytecode_index: u32,
}

#[derive(Debug)]
struct LibJvmMapping {
    start: u64,
    end: u64,
    file_offset: u64,
    path: String,
}

struct JitCache {
    entries: LruCache<u64, JitEntry>,
    bytes: usize,
    max_bytes: usize,
    max_entries: usize,
    published_stats: HotspotJitCacheStats,
}

impl JitCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        let max_entries = max_entries.max(1);
        Self {
            entries: LruCache::new(NonZeroUsize::new(max_entries).unwrap()),
            bytes: 0,
            max_bytes,
            max_entries,
            published_stats: HotspotJitCacheStats::default(),
        }
    }

    fn publish_stats(&mut self) {
        self.published_stats.publish(HotspotJitCacheStats {
            entries: self.entries.len() as u64,
            budget_bytes: self.bytes as u64,
        });
    }

    fn take(&mut self, address: u64) -> Option<JitEntry> {
        let entry = self.entries.pop(&address)?;
        self.bytes = self.bytes.saturating_sub(entry.cache_weight());
        Some(entry)
    }

    fn remove(&mut self, address: u64) {
        let _ = self.take(address);
    }

    fn name_pointer(&self, address: u64) -> Option<u64> {
        self.entries
            .peek(&address)
            .map(|entry| entry.fingerprint.name_pointer)
    }

    fn insert(&mut self, address: u64, entry: JitEntry) {
        self.remove(address);
        let weight = entry.cache_weight();
        if weight > self.max_bytes {
            return;
        }

        while self.entries.len() >= self.max_entries
            || self.bytes > self.max_bytes.saturating_sub(weight)
        {
            let Some((_, evicted)) = self.entries.pop_lru() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(evicted.cache_weight());
        }

        self.bytes = self.bytes.saturating_add(weight);
        // Capacity was made available above, so put() cannot evict an entry
        // behind the byte accounting.
        let replaced = self.entries.put(address, entry);
        debug_assert!(replaced.is_none());
    }
}

impl Drop for JitCache {
    fn drop(&mut self) {
        self.published_stats
            .publish(HotspotJitCacheStats::default());
    }
}

impl Default for JitCache {
    fn default() -> Self {
        Self::new(MAX_JIT_CACHE_ENTRIES, MAX_JIT_CACHE_BYTES)
    }
}

struct PcSymbolizer {
    pid: u32,
    memory: RemoteMemory,
    offsets: VmOffsets,
    heaps: Vec<HeapRange>,
    nmethod_buffer: Box<[u8]>,
    jit_cache: JitCache,
}

struct PublishJitCacheStatsOnDrop<'a>(&'a mut PcSymbolizer);

impl Drop for PublishJitCacheStatsOnDrop<'_> {
    fn drop(&mut self) {
        self.0.jit_cache.publish_stats();
    }
}

impl PcSymbolizer {
    fn new(pid: u32) -> Result<Self> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(HotspotError::new(
                HotspotSymbolizeStatus::InvalidArgument,
                format!("invalid PID {pid}"),
            ));
        }

        let mapping = find_libjvm_mapping(pid)?;
        let elf_data = read_mapped_elf(pid, &mapping)?;
        let elf = object::File::parse(&*elf_data)
            .map_err(|error| HotspotError::unsupported(format!("parse libjvm.so: {error}")))?;
        let load_bias = calculate_load_bias(&elf_data, &mapping)?;
        let memory = RemoteMemory::new(pid);
        let introspection = Introspection::load(&elf, load_bias)?;
        let offsets = VmOffsets::load(&memory, &introspection)?;
        let heaps = gather_heap_info(&memory, &offsets)?;
        if heaps.is_empty() {
            return Err(HotspotError::target("HotSpot CodeCache is not initialized"));
        }
        let nmethod_buffer = vec![0; offsets.nmethod.size].into_boxed_slice();

        debug!(
            "created HotSpot JIT symbolizer for PID {} (JDK {}, {} CodeHeap ranges)",
            pid,
            offsets.version >> 24,
            heaps.len()
        );
        Ok(Self {
            pid,
            memory,
            offsets,
            heaps,
            nmethod_buffer,
            jit_cache: JitCache::default(),
        })
    }

    fn code_heap_ranges(&self) -> Box<[CodeHeapAddressRange]> {
        self.heaps
            .iter()
            .map(|heap| CodeHeapAddressRange {
                start: heap.code_start,
                end: heap.code_end,
            })
            .collect()
    }

    fn symbolize_pc(&mut self, pc: u64) -> Result<Vec<SymbolFrame>> {
        if pc == 0 {
            return Err(HotspotError::new(
                HotspotSymbolizeStatus::PcOutsideCodeCache,
                "zero PC is outside the HotSpot CodeCache",
            ));
        }
        let code_blob = find_code_blob(&self.memory, &self.offsets.heap_block, &self.heaps, pc)
            .map_err(|mut error| {
                error.message =
                    format!("symbolize PID {} PC {:#x}: {}", self.pid, pc, error.message);
                error
            })?;
        self.symbolize_code_blob(code_blob, pc)
            .map_err(|mut error| {
                error.message = format!(
                    "symbolize PID {} PC {:#x} CodeBlob {:#x}: {}",
                    self.pid, pc, code_blob, error.message
                );
                error
            })
    }

    fn symbolize_code_blob(&mut self, code_blob: u64, pc: u64) -> Result<Vec<SymbolFrame>> {
        // A cached address is already known to be an nmethod. Avoid reading its
        // static CodeBlob name on every hit; the full fingerprint transaction
        // below still rejects reclamation or reuse.
        if let Some(name_pointer) = self.jit_cache.name_pointer(code_blob) {
            return self.symbolize_nmethod(code_blob, pc, name_pointer);
        }

        let name_pointer = self.read_ptr_at(code_blob, self.offsets.code_blob.name)?;
        if name_pointer == 0 {
            return Err(HotspotError::invalid_data("CodeBlob name pointer is null"));
        }
        let name = read_c_string(&self.memory, name_pointer, 1024)?;
        if name.is_empty() {
            return Err(HotspotError::invalid_data("CodeBlob name is empty"));
        }

        if name.ends_with("nmethod") {
            return self.symbolize_nmethod(code_blob, pc, name_pointer);
        }

        // A reclaimed nmethod can be replaced by another CodeBlob kind at the
        // same address. Never leave its generation-local metadata reachable.
        self.jit_cache.remove(code_blob);
        let raw_code_start = self.read_u64_at(code_blob, self.offsets.code_blob.code_begin)?;
        let raw_code_end = self.read_u64_at(code_blob, self.offsets.code_blob.code_end)?;
        let (code_start, code_end) = self.decode_code_range(
            code_blob,
            raw_code_start as u32,
            raw_code_end as u32,
            raw_code_start,
            raw_code_end,
        )?;
        if code_start == 0 || code_end <= code_start || pc < code_start || pc >= code_end {
            return Err(HotspotError::invalid_data(format!(
                "PC {pc:#x} is outside CodeBlob code range [{code_start:#x}, {code_end:#x})"
            )));
        }

        let pc_delta = pc - code_start;
        Ok(vec![SymbolFrame {
            function_name: Arc::from(name),
            source_file: Arc::from(""),
            source_line: 0,
            bytecode_index: pc_delta.min(u32::MAX as u64) as u32,
        }])
    }

    fn symbolize_nmethod(
        &mut self,
        code_blob: u64,
        pc: u64,
        expected_name_pointer: u64,
    ) -> Result<Vec<SymbolFrame>> {
        let before = match self.read_nmethod_snapshot(code_blob) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.jit_cache.remove(code_blob);
                return Err(error);
            }
        };
        if before.fingerprint.name_pointer != expected_name_pointer {
            self.jit_cache.remove(code_blob);
            return Err(HotspotError::new(
                HotspotSymbolizeStatus::JitDataChanged,
                "CodeBlob changed before nmethod symbolization",
            ));
        }
        let code_start = before.fingerprint.code_start;
        let code_end = before.fingerprint.code_end;
        if code_start == 0 || code_end <= code_start || pc < code_start || pc >= code_end {
            self.jit_cache.remove(code_blob);
            return Err(HotspotError::invalid_data(format!(
                "PC {pc:#x} is outside nmethod code range [{code_start:#x}, {code_end:#x})"
            )));
        }
        let pc_delta = pc - code_start;
        if pc_delta > i32::MAX as u64 {
            self.jit_cache.remove(code_blob);
            return Err(HotspotError::invalid_data(format!(
                "nmethod PC delta {pc_delta:#x} exceeds the supported range"
            )));
        }

        // Move the entry out of the LRU while it is being extended. The outer
        // handle mutex serializes callers, and moving Box/Arc/HashMap values
        // does not copy their backing allocations.
        let mut jit = match self.jit_cache.take(code_blob) {
            Some(jit) if jit.fingerprint == before.fingerprint => jit,
            _ => self.load_jit_entry(&before)?,
        };
        let frames = self.symbolize_jit(&mut jit, pc_delta as i32);

        // Method/Symbol misses above are pending inside the owned JitEntry.
        // Publish them only after the target nmethod and its PC mapping prove
        // stable for the whole transaction.
        let after = self.read_nmethod_snapshot(code_blob).map_err(|error| {
            HotspotError::new(
                HotspotSymbolizeStatus::JitDataChanged,
                format!("could not revalidate nmethod: {error}"),
            )
        })?;
        let mapped_after = find_code_blob(&self.memory, &self.offsets.heap_block, &self.heaps, pc)
            .map_err(|error| {
                HotspotError::new(
                    HotspotSymbolizeStatus::JitDataChanged,
                    format!("could not revalidate PC mapping: {error}"),
                )
            })?;
        if !nmethod_transaction_is_stable(
            &before.fingerprint,
            &after.fingerprint,
            code_blob,
            mapped_after,
        ) {
            return Err(HotspotError::new(
                HotspotSymbolizeStatus::JitDataChanged,
                "nmethod generation changed during PC symbolization",
            ));
        }

        finish_stable_jit_symbolization(&mut self.jit_cache, code_blob, jit, frames)
    }

    fn decode_code_range(
        &self,
        code_blob: u64,
        code_start_offset: u32,
        code_end_offset: u32,
        code_start_pointer: u64,
        code_end_pointer: u64,
    ) -> Result<(u64, u64)> {
        if self.offsets.nmethod_uses_offsets {
            Ok((
                checked_add(code_blob, code_start_offset as u64, "CodeBlob code start")?,
                checked_add(code_blob, code_end_offset as u64, "CodeBlob code end")?,
            ))
        } else {
            Ok((code_start_pointer, code_end_pointer))
        }
    }

    fn read_u64_at(&self, base: u64, offset: usize) -> Result<u64> {
        let address = checked_add(base, offset as u64, "field address")?;
        self.memory
            .read_u64(address)
            .map_err(|error| HotspotError::target(format!("read {address:#x}: {error}")))
    }

    fn read_ptr_at(&self, base: u64, offset: usize) -> Result<u64> {
        self.read_u64_at(base, offset)
    }
}

struct Unsigned5Decoder<'a> {
    data: &'a [u8],
    position: usize,
    exclusion: u8,
}

impl<'a> Unsigned5Decoder<'a> {
    fn new(data: &'a [u8], exclusion: u8) -> Self {
        Self {
            data,
            position: 0,
            exclusion,
        }
    }

    fn read_byte(&mut self) -> Result<u8> {
        let byte = self.data.get(self.position).copied().ok_or_else(|| {
            HotspotError::invalid_data("unexpected end of HotSpot compressed data")
        })?;
        self.position += 1;
        Ok(byte)
    }

    fn get_unsigned(&mut self) -> Result<u32> {
        const LIMIT: u8 = 192;
        let mut byte = self.read_byte()?;
        if byte < self.exclusion {
            return Err(HotspotError::invalid_data(format!(
                "byte {byte:#x} is in the UNSIGNED5 excluded range"
            )));
        }
        let mut value = (byte - self.exclusion) as u32;
        let mut shift = 6;
        while byte >= LIMIT && shift < 30 {
            byte = self.read_byte()?;
            if byte < self.exclusion {
                return Err(HotspotError::invalid_data(format!(
                    "byte {byte:#x} is in the UNSIGNED5 excluded range"
                )));
            }
            value = value.wrapping_add(((byte - self.exclusion) as u32) << shift);
            shift += 6;
        }
        Ok(value)
    }

    fn get_signed(&mut self) -> Result<i32> {
        let value = self.get_unsigned()?;
        Ok((value >> 1) as i32 ^ -((value & 1) as i32))
    }

    fn decode_line_entry(&mut self, bytecode_index: &mut u32, line: &mut u32) -> Result<bool> {
        let byte = self.read_byte()?;
        match byte {
            0 => Ok(false),
            0xff => {
                *bytecode_index = bytecode_index.wrapping_add_signed(self.get_signed()?);
                *line = line.wrapping_add_signed(self.get_signed()?);
                Ok(true)
            }
            _ => {
                *bytecode_index = bytecode_index.wrapping_add((byte >> 3) as u32);
                *line = line.wrapping_add((byte & 7) as u32);
                Ok(true)
            }
        }
    }
}

struct RemoteByteReader<'a> {
    memory: &'a RemoteMemory,
    next_address: u64,
    chunk: [u8; LINE_READER_CHUNK_SIZE],
    position: usize,
    length: usize,
    recorded: Vec<u8>,
}

impl<'a> RemoteByteReader<'a> {
    fn new(memory: &'a RemoteMemory, address: u64) -> Self {
        Self {
            memory,
            next_address: address,
            chunk: [0; LINE_READER_CHUNK_SIZE],
            position: 0,
            length: 0,
            recorded: Vec::new(),
        }
    }

    fn read_byte(&mut self) -> Result<u8> {
        if self.position == self.length {
            let remaining = MAX_LINE_TABLE_SIZE.saturating_sub(self.recorded.len());
            if remaining == 0 {
                return Err(HotspotError::invalid_data(format!(
                    "HotSpot line table exceeds {MAX_LINE_TABLE_SIZE} bytes"
                )));
            }
            // Metaspace is committed a page at a time. A valid line table may
            // terminate at the end of the last committed page, so prefetching
            // the full chunk across that boundary would turn a usable table
            // into a process_vm_readv short-read failure.
            let read_length = remaining
                .min(self.chunk.len())
                .min(remote_page_remaining(self.next_address));
            self.memory
                .read_at(self.next_address, &mut self.chunk[..read_length])
                .map_err(|error| {
                    HotspotError::target(format!("read HotSpot line table: {error}"))
                })?;
            self.next_address =
                checked_add(self.next_address, read_length as u64, "line table reader")?;
            self.position = 0;
            self.length = read_length;
        }
        let byte = self.chunk[self.position];
        self.position += 1;
        self.recorded.push(byte);
        Ok(byte)
    }

    fn get_unsigned(&mut self, exclusion: u8) -> Result<u32> {
        const LIMIT: u8 = 192;
        let mut byte = self.read_byte()?;
        if byte < exclusion {
            return Err(HotspotError::invalid_data(format!(
                "byte {byte:#x} is in the UNSIGNED5 excluded range"
            )));
        }
        let mut value = (byte - exclusion) as u32;
        let mut shift = 6;
        while byte >= LIMIT && shift < 30 {
            byte = self.read_byte()?;
            if byte < exclusion {
                return Err(HotspotError::invalid_data(format!(
                    "byte {byte:#x} is in the UNSIGNED5 excluded range"
                )));
            }
            value = value.wrapping_add(((byte - exclusion) as u32) << shift);
            shift += 6;
        }
        Ok(value)
    }

    fn get_signed(&mut self, exclusion: u8) -> Result<i32> {
        let value = self.get_unsigned(exclusion)?;
        Ok((value >> 1) as i32 ^ -((value & 1) as i32))
    }
}

fn remote_page_remaining(address: u64) -> usize {
    REMOTE_READ_PAGE_SIZE - (address % REMOTE_READ_PAGE_SIZE as u64) as usize
}

fn read_line_table(memory: &RemoteMemory, address: u64, exclusion: u8) -> Result<Vec<u8>> {
    let mut reader = RemoteByteReader::new(memory, address);
    let mut bytecode_index = 0u32;
    let mut line = 0u32;
    loop {
        let byte = reader.read_byte()?;
        match byte {
            0 => return Ok(reader.recorded),
            0xff => {
                bytecode_index = bytecode_index.wrapping_add_signed(reader.get_signed(exclusion)?);
                line = line.wrapping_add_signed(reader.get_signed(exclusion)?);
            }
            _ => {
                bytecode_index = bytecode_index.wrapping_add((byte >> 3) as u32);
                line = line.wrapping_add((byte & 7) as u32);
            }
        }
    }
}

fn minimum_line_number(data: &[u8], exclusion: u8) -> u32 {
    let mut decoder = Unsigned5Decoder::new(data, exclusion);
    let mut bytecode_index = 0;
    let mut line = 0;
    let mut minimum = u32::MAX;
    while matches!(
        decoder.decode_line_entry(&mut bytecode_index, &mut line),
        Ok(true)
    ) {
        if line > 0 {
            minimum = minimum.min(line);
        }
    }
    if minimum == u32::MAX {
        0
    } else {
        minimum
    }
}

fn map_bytecode_index_to_line(data: &[u8], exclusion: u8, target: u32) -> u32 {
    let mut decoder = Unsigned5Decoder::new(data, exclusion);
    let mut bytecode_index = 0;
    let mut line = 0;
    let mut best_bytecode_index = 0;
    let mut best_line = 0;
    while matches!(
        decoder.decode_line_entry(&mut bytecode_index, &mut line),
        Ok(true)
    ) {
        if bytecode_index == target {
            return line;
        }
        if bytecode_index >= best_bytecode_index && bytecode_index < target {
            best_bytecode_index = bytecode_index;
            best_line = line;
        }
    }
    best_line
}

fn demangle_java_method(class: &str, method: &str, signature: &str) -> String {
    let Some(close_parenthesis) = signature.find(')') else {
        return String::new();
    };
    if !signature.starts_with('(') {
        return String::new();
    }
    let Some((return_type, return_consumed)) = parse_java_type(&signature[close_parenthesis + 1..])
    else {
        return String::new();
    };
    if return_consumed != signature.len() - close_parenthesis - 1 {
        return String::new();
    }

    let mut arguments = Vec::new();
    let mut remaining = &signature[1..close_parenthesis];
    while !remaining.is_empty() {
        let Some((argument, consumed)) = parse_java_type(remaining) else {
            return String::new();
        };
        arguments.push(argument);
        remaining = &remaining[consumed..];
    }
    format!(
        "{} {}.{}({})",
        return_type,
        class.replace('/', "."),
        method,
        arguments.join(", ")
    )
}

fn parse_java_type(signature: &str) -> Option<(String, usize)> {
    let bytes = signature.as_bytes();
    let mut arrays = 0usize;
    while bytes.get(arrays) == Some(&b'[') {
        arrays += 1;
    }
    let type_byte = *bytes.get(arrays)?;
    let (mut name, consumed) = match type_byte {
        b'B' => ("byte".to_string(), arrays + 1),
        b'C' => ("char".to_string(), arrays + 1),
        b'D' => ("double".to_string(), arrays + 1),
        b'F' => ("float".to_string(), arrays + 1),
        b'I' => ("int".to_string(), arrays + 1),
        b'J' => ("long".to_string(), arrays + 1),
        b'S' => ("short".to_string(), arrays + 1),
        b'V' => ("void".to_string(), arrays + 1),
        b'Z' => ("boolean".to_string(), arrays + 1),
        b'L' => {
            let tail = &signature[arrays + 1..];
            let end = tail.find(';')?;
            (tail[..end].replace('/', "."), arrays + end + 2)
        }
        _ => return None,
    };
    for _ in 0..arrays {
        name.push_str("[]");
    }
    Some((name, consumed))
}

fn find_libjvm_mapping(pid: u32) -> Result<LibJvmMapping> {
    let maps_path = format!("/proc/{pid}/maps");
    let maps = fs::read_to_string(&maps_path)
        .map_err(|error| HotspotError::target(format!("read {maps_path}: {error}")))?;

    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let Some(range) = fields.next() else { continue };
        let Some(permissions) = fields.next() else {
            continue;
        };
        let Some(file_offset) = fields.next() else {
            continue;
        };
        let _device = fields.next();
        let _inode = fields.next();
        let path = fields.collect::<Vec<_>>().join(" ");
        if !permissions.as_bytes().contains(&b'x') || !path.contains("libjvm.so") {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let start = u64::from_str_radix(start, 16)
            .map_err(|error| HotspotError::target(format!("parse libjvm mapping: {error}")))?;
        let end = u64::from_str_radix(end, 16)
            .map_err(|error| HotspotError::target(format!("parse libjvm mapping: {error}")))?;
        let file_offset = u64::from_str_radix(file_offset, 16)
            .map_err(|error| HotspotError::target(format!("parse libjvm offset: {error}")))?;
        return Ok(LibJvmMapping {
            start,
            end,
            file_offset,
            path,
        });
    }
    Err(HotspotError::target(format!(
        "HotSpot libjvm.so mapping not found in PID {pid}"
    )))
}

fn read_mapped_elf(pid: u32, mapping: &LibJvmMapping) -> Result<Vec<u8>> {
    let map_file = format!(
        "/proc/{pid}/map_files/{:x}-{:x}",
        mapping.start, mapping.end
    );
    match read_regular_file_bounded(Path::new(&map_file), MAX_LIBJVM_ELF_SIZE) {
        Ok(data) => return Ok(data),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return Err(invalid_libjvm_file(pid, Path::new(&map_file), error));
        }
        Err(_) => {}
    }

    let path = mapping
        .path
        .strip_suffix(" (deleted)")
        .unwrap_or(&mapping.path);
    let relative = path.strip_prefix('/').unwrap_or(path);
    let process_root_path = Path::new(&format!("/proc/{pid}/root")).join(relative);
    match read_regular_file_bounded(&process_root_path, MAX_LIBJVM_ELF_SIZE) {
        Ok(data) => return Ok(data),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return Err(invalid_libjvm_file(pid, &process_root_path, error));
        }
        Err(_) => {}
    }
    read_regular_file_bounded(Path::new(path), MAX_LIBJVM_ELF_SIZE)
        .map_err(|error| invalid_libjvm_file(pid, Path::new(path), error))
}

fn invalid_libjvm_file(pid: u32, path: &Path, error: io::Error) -> HotspotError {
    HotspotError::target(format!(
        "read libjvm.so for PID {pid} at {}: {error}",
        path.display()
    ))
}

fn read_regular_file_bounded(path: &Path, max_size: usize) -> io::Result<Vec<u8>> {
    // O_NONBLOCK prevents a target-controlled path from hanging the agent if
    // it is raced to a FIFO or another special file before fstat() below.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "libjvm.so mapping is not a regular file",
        ));
    }

    let file_size = usize::try_from(metadata.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "libjvm.so length does not fit the agent address space",
        )
    })?;
    if file_size > max_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("libjvm.so length {file_size} exceeds the {max_size}-byte limit"),
        ));
    }

    let mut data = Vec::new();
    data.try_reserve_exact(file_size).map_err(|error| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("reserve libjvm.so buffer: {error}"),
        )
    })?;
    let mut chunk = [0u8; ELF_READ_CHUNK_SIZE];
    loop {
        let remaining = max_size.checked_sub(data.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "libjvm.so length overflow")
        })?;
        // Read one byte beyond the remaining allowance to detect a file that
        // grew after fstat(), without ever retaining more than max_size bytes.
        let read_length = chunk.len().min(remaining.saturating_add(1));
        let count = file.read(&mut chunk[..read_length])?;
        if count == 0 {
            return Ok(data);
        }
        if count > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("libjvm.so exceeds the {max_size}-byte limit while reading"),
            ));
        }
        let required_length = data.len().checked_add(count).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "libjvm.so length overflow")
        })?;
        if required_length > data.capacity() {
            let doubled = data.capacity().saturating_mul(2);
            let target_capacity = required_length
                .max(doubled)
                .max(ELF_READ_CHUNK_SIZE.min(max_size))
                .min(max_size);
            data.try_reserve_exact(target_capacity - data.len())
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        format!("grow libjvm.so buffer: {error}"),
                    )
                })?;
        }
        data.extend_from_slice(&chunk[..count]);
    }
}

fn calculate_load_bias(data: &[u8], mapping: &LibJvmMapping) -> Result<u64> {
    let header = FileHeader64::<Endianness>::parse(data)
        .map_err(|error| HotspotError::unsupported(format!("parse ELF header: {error}")))?;
    let endian = header
        .endian()
        .map_err(|error| HotspotError::unsupported(format!("parse ELF endian: {error}")))?;
    let program_headers = header.program_headers(endian, data).map_err(|error| {
        HotspotError::unsupported(format!("parse ELF program headers: {error}"))
    })?;

    for program_header in program_headers {
        if program_header.p_type(endian) != PT_LOAD {
            continue;
        }
        let file_start = program_header.p_offset(endian);
        let file_end = file_start.saturating_add(program_header.p_filesz(endian));
        if mapping.file_offset < file_start || mapping.file_offset >= file_end {
            continue;
        }
        let elf_address = program_header
            .p_vaddr(endian)
            .checked_add(mapping.file_offset - file_start)
            .ok_or_else(|| HotspotError::unsupported("libjvm.so ELF address overflow"))?;
        return mapping.start.checked_sub(elf_address).ok_or_else(|| {
            HotspotError::unsupported("libjvm.so mapping precedes its ELF virtual address")
        });
    }
    Err(HotspotError::unsupported(
        "cannot calculate libjvm.so load bias",
    ))
}

fn lookup_symbol(elf: &object::File<'_>, name: &str) -> Result<u64> {
    elf.symbols()
        .chain(elf.dynamic_symbols())
        .find_map(|symbol| {
            (symbol.address() != 0 && symbol.name().ok() == Some(name)).then_some(symbol.address())
        })
        .ok_or_else(|| HotspotError::unsupported(format!("libjvm.so symbol '{name}' not found")))
}

#[derive(Clone, Copy)]
struct IntrospectionTable {
    base: u64,
    stride: u64,
    type_offset: u64,
    field_offset: Option<u64>,
    value_offset: u64,
    address_offset: Option<u64>,
}

struct Introspection {
    structs: IntrospectionTable,
    types: IntrospectionTable,
}

impl Introspection {
    fn load(elf: &object::File<'_>, load_bias: u64) -> Result<Self> {
        let runtime_symbol = |name: &str| -> Result<u64> {
            checked_add(lookup_symbol(elf, name)?, load_bias, "ELF symbol address")
        };
        Ok(Self {
            structs: IntrospectionTable {
                base: runtime_symbol("gHotSpotVMStructs")?,
                stride: runtime_symbol("gHotSpotVMStructEntryArrayStride")?,
                type_offset: runtime_symbol("gHotSpotVMStructEntryTypeNameOffset")?,
                field_offset: Some(runtime_symbol("gHotSpotVMStructEntryFieldNameOffset")?),
                value_offset: runtime_symbol("gHotSpotVMStructEntryOffsetOffset")?,
                address_offset: Some(runtime_symbol("gHotSpotVMStructEntryAddressOffset")?),
            },
            types: IntrospectionTable {
                base: runtime_symbol("gHotSpotVMTypes")?,
                stride: runtime_symbol("gHotSpotVMTypeEntryArrayStride")?,
                type_offset: runtime_symbol("gHotSpotVMTypeEntryTypeNameOffset")?,
                field_offset: None,
                value_offset: runtime_symbol("gHotSpotVMTypeEntrySizeOffset")?,
                address_offset: None,
            },
        })
    }
}

#[derive(Default)]
struct RawVmData {
    fields: HashMap<(String, String), u64>,
    sizes: HashMap<String, u64>,
}

impl RawVmData {
    fn load(memory: &RemoteMemory, introspection: &Introspection) -> Result<Self> {
        let mut data = Self::default();
        parse_introspection_table(memory, introspection.types, &mut data)?;
        parse_introspection_table(memory, introspection.structs, &mut data)?;
        Ok(data)
    }

    fn size(&self, types: &[&str]) -> Result<usize> {
        for type_name in types {
            if let Some(value) = self.sizes.get(*type_name) {
                return checked_usize(*value, &format!("{type_name}.Sizeof"));
            }
        }
        Err(HotspotError::unsupported(format!(
            "HotSpot type size not found: {}",
            types.join(" or ")
        )))
    }

    fn field(&self, types: &[&str], fields: &[&str]) -> Result<usize> {
        self.optional_field(types, fields)?.ok_or_else(|| {
            HotspotError::unsupported(format!(
                "HotSpot field not found: {}.{}",
                types.join(" or "),
                fields.join(" or ")
            ))
        })
    }

    fn optional_field(&self, types: &[&str], fields: &[&str]) -> Result<Option<usize>> {
        for type_name in types {
            for field_name in fields {
                if let Some(value) = self
                    .fields
                    .get(&(type_name.to_string(), field_name.to_string()))
                {
                    return checked_usize(*value, &format!("{type_name}.{field_name}")).map(Some);
                }
            }
        }
        Ok(None)
    }

    fn static_address(&self, types: &[&str], fields: &[&str]) -> Result<Option<u64>> {
        for type_name in types {
            for field_name in fields {
                if let Some(value) = self
                    .fields
                    .get(&(type_name.to_string(), field_name.to_string()))
                {
                    return Ok(Some(*value));
                }
            }
        }
        Ok(None)
    }
}

fn parse_introspection_table(
    memory: &RemoteMemory,
    table: IntrospectionTable,
    output: &mut RawVmData,
) -> Result<()> {
    let stride = read_remote_u64(memory, table.stride)?;
    let type_offset = checked_usize(read_remote_u64(memory, table.type_offset)?, "type offset")?;
    let field_offset = table
        .field_offset
        .map(|address| read_remote_u64(memory, address))
        .transpose()?
        .map(|value| checked_usize(value, "field name offset"))
        .transpose()?;
    let value_offset = checked_usize(read_remote_u64(memory, table.value_offset)?, "value offset")?;
    let address_offset = table
        .address_offset
        .map(|address| read_remote_u64(memory, address))
        .transpose()?
        .map(|value| checked_usize(value, "address offset"))
        .transpose()?;
    let base = read_remote_u64(memory, table.base)?;

    if base == 0 || stride == 0 || stride > MAX_INTROSPECTION_STRIDE {
        return Err(HotspotError::unsupported(format!(
            "invalid HotSpot introspection table ({base:#x}, stride {stride})"
        )));
    }
    let stride = stride as usize;
    for index in 0..MAX_INTROSPECTION_ENTRIES {
        let address = checked_add(
            base,
            (index as u64).saturating_mul(stride as u64),
            "introspection entry",
        )?;
        let mut entry = vec![0; stride];
        memory.read_at(address, &mut entry).map_err(|error| {
            HotspotError::target(format!("read HotSpot introspection entry: {error}"))
        })?;
        let type_pointer = read_slice_u64(&entry, type_offset, "introspection type pointer")?;
        if type_pointer == 0 {
            return Ok(());
        }
        let type_name = read_c_string(memory, type_pointer, 512)?;
        if let Some(field_offset) = field_offset {
            let field_pointer =
                read_slice_u64(&entry, field_offset, "introspection field pointer")?;
            if field_pointer == 0 {
                continue;
            }
            let field_name = read_c_string(memory, field_pointer, 512)?;
            let address_value = match address_offset {
                Some(offset) => read_slice_u64(&entry, offset, "VMStruct address")?,
                None => 0,
            };
            let value = if address_value != 0 {
                address_value
            } else {
                read_slice_u64(&entry, value_offset, "VMStruct offset")?
            };
            output.fields.insert((type_name, field_name), value);
        } else {
            let value = read_slice_u64(&entry, value_offset, "VMType size")?;
            output.sizes.insert(type_name, value);
        }
    }
    Err(HotspotError::unsupported(
        "HotSpot introspection table is not terminated",
    ))
}

fn read_remote_u64(memory: &RemoteMemory, address: u64) -> Result<u64> {
    memory
        .read_u64(address)
        .map_err(|error| HotspotError::target(format!("read target address {address:#x}: {error}")))
}

fn read_c_string(memory: &RemoteMemory, address: u64, max_length: usize) -> Result<String> {
    if address == 0 {
        return Ok(String::new());
    }
    let mut bytes = Vec::with_capacity(max_length.min(128));
    let mut cursor = address;
    while bytes.len() < max_length {
        let remaining = max_length - bytes.len();
        let mut chunk = [0u8; 64];
        // Remote mappings are page based. Avoid making process_vm_readv cross a
        // page boundary after an otherwise valid terminating NUL.
        let page_remaining = remote_page_remaining(cursor);
        let read_length = remaining.min(chunk.len()).min(page_remaining);
        memory
            .read_at(cursor, &mut chunk[..read_length])
            .map_err(|error| {
                HotspotError::target(format!("read target string at {address:#x}: {error}"))
            })?;
        if let Some(end) = chunk[..read_length].iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return String::from_utf8(bytes).map_err(|error| {
                HotspotError::invalid_data(format!("invalid UTF-8 target string: {error}"))
            });
        }
        bytes.extend_from_slice(&chunk[..read_length]);
        cursor = checked_add(cursor, read_length as u64, "target string address")?;
    }
    Err(HotspotError::invalid_data(format!(
        "target string at {address:#x} exceeds {max_length} bytes"
    )))
}

fn checked_usize(value: u64, name: &str) -> Result<usize> {
    usize::try_from(value)
        .map_err(|_| HotspotError::unsupported(format!("{name} value {value} is too large")))
}

fn checked_add(left: u64, right: u64, name: &str) -> Result<u64> {
    left.checked_add(right)
        .ok_or_else(|| HotspotError::invalid_data(format!("{name} address overflow")))
}

fn read_slice_u64(data: &[u8], offset: usize, name: &str) -> Result<u64> {
    let bytes = data
        .get(offset..offset.saturating_add(8))
        .ok_or_else(|| HotspotError::unsupported(format!("{name} is outside its structure")))?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_slice_u32(data: &[u8], offset: usize, name: &str) -> Result<u32> {
    let bytes = data
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| HotspotError::invalid_data(format!("{name} is outside its structure")))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_slice_u16(data: &[u8], offset: usize, name: &str) -> Result<u16> {
    let bytes = data
        .get(offset..offset.saturating_add(2))
        .ok_or_else(|| HotspotError::invalid_data(format!("{name} is outside its structure")))?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_slice_u8(data: &[u8], offset: usize, name: &str) -> Result<u8> {
    data.get(offset)
        .copied()
        .ok_or_else(|| HotspotError::invalid_data(format!("{name} is outside its structure")))
}

#[derive(Clone, Copy)]
enum SourceFileLayout {
    ConstantPoolIndex(usize),
    InstanceKlassIndex(usize),
    InstanceKlassPointer(usize),
}

struct CodeBlobOffsets {
    name: usize,
    code_begin: usize,
    code_end: usize,
    size: Option<usize>,
    relocation_size: Option<usize>,
    mutable_data_size: Option<usize>,
    mutable_data: Option<usize>,
}

struct CodeCacheOffsets {
    heap: Option<u64>,
    heaps: Option<u64>,
}

struct CodeHeapOffsets {
    size: usize,
    log2_segment_size: usize,
    memory: usize,
    segmap: usize,
}

struct ConstantPoolOffsets {
    size: usize,
    pool_holder: usize,
}

struct ConstMethodOffsets {
    size: usize,
    constants: usize,
    code_size: usize,
    flags: usize,
    name_index: usize,
    signature_index: usize,
}

struct GrowableArrayOffsets {
    size: usize,
    length: usize,
    data: usize,
}

struct HeapBlockOffsets {
    size: usize,
    used: usize,
}

struct InstanceKlassOffsets {
    size: usize,
    name: usize,
}

struct NmethodOffsets {
    size: usize,
    compile_id: usize,
    entry_bci: Option<usize>,
    metadata_offset: Option<usize>,
    scopes_pcs_offset: usize,
    dependencies_offset: Option<usize>,
    immutable_data: Option<usize>,
    immutable_data_size: Option<usize>,
    immutable_data_ref_count_offset: Option<usize>,
    method: usize,
    scopes_data_offset: usize,
}

struct PcDescOffsets {
    size: usize,
    pc_offset: usize,
    scope_decode_offset: usize,
}

struct SymbolOffsets {
    body: usize,
    length: usize,
}

struct VirtualSpaceOffsets {
    low_boundary: usize,
    high_boundary: usize,
}

struct VmOffsets {
    version: u32,
    unsigned5_x: u8,
    nmethod_uses_offsets: bool,
    code_blob: CodeBlobOffsets,
    code_cache: CodeCacheOffsets,
    code_heap: CodeHeapOffsets,
    constant_pool: ConstantPoolOffsets,
    const_method: ConstMethodOffsets,
    growable_array: GrowableArrayOffsets,
    heap_block: HeapBlockOffsets,
    instance_klass: InstanceKlassOffsets,
    method_const_method: usize,
    nmethod: NmethodOffsets,
    pc_desc: PcDescOffsets,
    source_file: SourceFileLayout,
    symbol: SymbolOffsets,
    virtual_space: VirtualSpaceOffsets,
}

impl VmOffsets {
    fn load(memory: &RemoteMemory, introspection: &Introspection) -> Result<Self> {
        let raw = RawVmData::load(memory, introspection)?;

        let code_cache_heap = raw.static_address(&["CodeCache"], &["_heap"])?;
        let code_cache_heaps = raw.static_address(&["CodeCache"], &["_heaps"])?;
        if code_cache_heap.is_none() && code_cache_heaps.is_none() {
            return Err(HotspotError::unsupported(
                "neither CodeCache::_heap nor CodeCache::_heaps was exported",
            ));
        }

        let constant_pool_source = raw.optional_field(
            &["ConstantPool", "constantPoolOopDesc"],
            &["_source_file_name_index"],
        )?;
        let instance_source_index = raw.optional_field(
            &["InstanceKlass", "instanceKlass"],
            &["_source_file_name_index"],
        )?;
        let oop_size = raw.size(&["oopDesc"])?;
        let mut klass_name = raw.field(&["Klass"], &["_name"])?;
        let source_file = if let Some(offset) = constant_pool_source {
            SourceFileLayout::ConstantPoolIndex(offset)
        } else if let Some(offset) = instance_source_index {
            SourceFileLayout::InstanceKlassIndex(offset)
        } else {
            let offset = raw.field(&["InstanceKlass", "instanceKlass"], &["_source_file_name"])?;
            klass_name = klass_name
                .checked_add(oop_size)
                .ok_or_else(|| HotspotError::unsupported("Klass._name offset overflow"))?;
            SourceFileLayout::InstanceKlassPointer(
                offset.checked_add(oop_size).ok_or_else(|| {
                    HotspotError::unsupported("InstanceKlass source offset overflow")
                })?,
            )
        };

        let length =
            if let Some(offset) = raw.optional_field(&["Symbol"], &["_length_and_refcount"])? {
                offset
                    .checked_add(2)
                    .ok_or_else(|| HotspotError::unsupported("Symbol length offset overflow"))?
            } else {
                raw.field(&["Symbol"], &["_length"])?
            };

        let growable_length = raw
            .optional_field(&["GrowableArrayBase"], &["_len"])?
            .or(raw.optional_field(&["GenericGrowableArray"], &["_len"])?)
            .ok_or_else(|| {
                HotspotError::unsupported("HotSpot GrowableArray length field not found")
            })?;
        let immutable_data =
            raw.optional_field(&["nmethod", "CompiledMethod"], &["_immutable_data"])?;
        let mutable_data = raw.optional_field(&["CodeBlob"], &["_mutable_data"])?;
        let heap_block_used = raw
            .field(&["HeapBlock"], &["_header"])?
            .checked_add(raw.field(&["HeapBlock::Header"], &["_used"])?)
            .ok_or_else(|| HotspotError::unsupported("HeapBlock used offset overflow"))?;

        let version = read_jvm_version(memory, &raw)?;
        if version >> 24 < 7 {
            return Err(HotspotError::unsupported(format!(
                "unsupported HotSpot version {} (minimum is 7)",
                version >> 24
            )));
        }

        let offsets = Self {
            version,
            unsigned5_x: unsigned5_x_for_version(version),
            nmethod_uses_offsets: code_cache_heap.is_some() || immutable_data.is_some(),
            code_blob: CodeBlobOffsets {
                name: raw.field(&["CodeBlob"], &["_name"])?,
                code_begin: raw.field(&["CodeBlob"], &["_code_begin", "_code_offset"])?,
                code_end: raw.field(&["CodeBlob"], &["_code_end", "_data_offset"])?,
                size: raw.optional_field(&["CodeBlob"], &["_size"])?,
                relocation_size: raw.optional_field(&["CodeBlob"], &["_relocation_size"])?,
                mutable_data_size: raw.optional_field(&["CodeBlob"], &["_mutable_data_size"])?,
                mutable_data,
            },
            code_cache: CodeCacheOffsets {
                heap: code_cache_heap,
                heaps: code_cache_heaps,
            },
            code_heap: CodeHeapOffsets {
                size: raw.size(&["CodeHeap"])?,
                log2_segment_size: raw.field(&["CodeHeap"], &["_log2_segment_size"])?,
                memory: raw.field(&["CodeHeap"], &["_memory"])?,
                segmap: raw.field(&["CodeHeap"], &["_segmap"])?,
            },
            constant_pool: ConstantPoolOffsets {
                size: raw.size(&["ConstantPool", "constantPoolOopDesc"])?,
                pool_holder: raw
                    .field(&["ConstantPool", "constantPoolOopDesc"], &["_pool_holder"])?,
            },
            const_method: ConstMethodOffsets {
                size: raw.size(&["ConstMethod", "constMethodOopDesc"])?,
                constants: raw.field(&["ConstMethod", "constMethodOopDesc"], &["_constants"])?,
                code_size: raw.field(&["ConstMethod", "constMethodOopDesc"], &["_code_size"])?,
                flags: raw.field(
                    &["ConstMethod", "constMethodOopDesc"],
                    &["_flags", "_flags._flags"],
                )?,
                name_index: raw.field(&["ConstMethod", "constMethodOopDesc"], &["_name_index"])?,
                signature_index: raw.field(
                    &["ConstMethod", "constMethodOopDesc"],
                    &["_signature_index"],
                )?,
            },
            growable_array: GrowableArrayOffsets {
                size: raw.size(&["GrowableArray<int>"])?,
                length: growable_length,
                data: raw.field(&["GrowableArray<int>"], &["_data"])?,
            },
            heap_block: HeapBlockOffsets {
                size: raw.size(&["HeapBlock"])?,
                used: heap_block_used,
            },
            instance_klass: InstanceKlassOffsets {
                size: raw.size(&["InstanceKlass", "instanceKlass"])?,
                name: klass_name,
            },
            method_const_method: raw.field(&["Method", "methodOopDesc"], &["_constMethod"])?,
            nmethod: NmethodOffsets {
                size: raw.size(&["nmethod"])?,
                compile_id: raw.field(&["nmethod"], &["_compile_id"])?,
                entry_bci: raw.optional_field(&["nmethod"], &["_entry_bci"])?,
                metadata_offset: raw.optional_field(
                    &["nmethod", "CompiledMethod"],
                    &["_metadata_offset", "_oops_offset"],
                )?,
                scopes_pcs_offset: raw
                    .field(&["nmethod", "CompiledMethod"], &["_scopes_pcs_offset"])?,
                dependencies_offset: raw
                    .optional_field(&["nmethod", "CompiledMethod"], &["_dependencies_offset"])?,
                immutable_data,
                immutable_data_size: raw
                    .optional_field(&["nmethod", "CompiledMethod"], &["_immutable_data_size"])?,
                immutable_data_ref_count_offset: raw.optional_field(
                    &["nmethod", "CompiledMethod"],
                    &["_immutable_data_ref_count_offset"],
                )?,
                method: raw.field(&["nmethod", "CompiledMethod"], &["_method"])?,
                scopes_data_offset: raw.field(
                    &["nmethod", "CompiledMethod"],
                    &["_scopes_data_offset", "_scopes_data_begin"],
                )?,
            },
            pc_desc: PcDescOffsets {
                size: raw.size(&["PcDesc"])?,
                pc_offset: raw.field(&["PcDesc"], &["_pc_offset"])?,
                scope_decode_offset: raw.field(&["PcDesc"], &["_scope_decode_offset"])?,
            },
            source_file,
            symbol: SymbolOffsets {
                body: raw.field(&["Symbol"], &["_body"])?,
                length,
            },
            virtual_space: VirtualSpaceOffsets {
                low_boundary: raw.field(&["VirtualSpace"], &["_low_boundary"])?,
                high_boundary: raw.field(&["VirtualSpace"], &["_high_boundary"])?,
            },
        };
        offsets.validate()?;
        Ok(offsets)
    }

    fn validate(&self) -> Result<()> {
        validate_size("CodeHeap", self.code_heap.size)?;
        validate_size("ConstantPool", self.constant_pool.size)?;
        validate_size("ConstMethod", self.const_method.size)?;
        validate_size("GrowableArray<int>", self.growable_array.size)?;
        validate_size("InstanceKlass", self.instance_klass.size)?;
        validate_size("nmethod", self.nmethod.size)?;
        if self.pc_desc.size == 0 || self.pc_desc.size > MAX_CLASS_SIZE {
            return Err(HotspotError::unsupported(format!(
                "invalid PcDesc size {}",
                self.pc_desc.size
            )));
        }
        validate_size("HeapBlock", self.heap_block.size)?;
        if self.heap_block.used >= self.heap_block.size {
            return Err(HotspotError::unsupported(format!(
                "invalid HeapBlock used offset {} for size {}",
                self.heap_block.used, self.heap_block.size
            )));
        }
        Ok(())
    }
}

fn validate_size(name: &str, size: usize) -> Result<()> {
    if size == 0 || size > MAX_CLASS_SIZE {
        return Err(HotspotError::unsupported(format!(
            "invalid {name} size {size}"
        )));
    }
    Ok(())
}

fn unsigned5_x_for_version(version: u32) -> u8 {
    // JDK-8292758 changed UNSIGNED5's excluded-byte base for JDK 20. The
    // JDK_Version::_current fallback below does not expose its separate build
    // byte, so comparing the packed build number would misclassify JDK 20 GA.
    u8::from(version >> 24 >= 20)
}

fn read_jvm_version(memory: &RemoteMemory, raw: &RawVmData) -> Result<u32> {
    if let Some(current) = raw.static_address(&["JDK_Version"], &["_current"])? {
        let packed = memory.read_u32(current).map_err(|error| {
            HotspotError::target(format!("read JDK_Version::_current: {error}"))
        })?;
        let major = packed & 0xff;
        let minor = (packed >> 8) & 0xff;
        let security = (packed >> 16) & 0xff;
        return Ok(major << 24 | minor << 16 | security << 8);
    }
    let read_component = |field: &str| -> Result<u32> {
        let address = raw
            .static_address(&["Abstract_VM_Version"], &[field])?
            .ok_or_else(|| {
                HotspotError::unsupported(format!("Abstract_VM_Version::{field} was not exported"))
            })?;
        memory.read_u32(address).map_err(|error| {
            HotspotError::target(format!("read Abstract_VM_Version::{field}: {error}"))
        })
    };
    let major = read_component("_vm_major_version")?;
    let minor = read_component("_vm_minor_version")?;
    let security = read_component("_vm_security_version")?;
    let build = read_component("_vm_build_number")?;
    Ok((major & 0xff) << 24 | (minor & 0xff) << 16 | (security & 0xff) << 8 | build & 0xff)
}

#[derive(Clone, Copy, Debug)]
struct HeapRange {
    code_start: u64,
    code_end: u64,
    segmap_start: u64,
    segmap_end: u64,
    segment_shift: u32,
}

fn gather_heap_info(memory: &RemoteMemory, offsets: &VmOffsets) -> Result<Vec<HeapRange>> {
    let (heap_pointer_address, heap_count) = if let Some(heap) = offsets.code_cache.heap {
        (heap, 1u32)
    } else {
        let heaps_address = offsets
            .code_cache
            .heaps
            .ok_or_else(|| HotspotError::unsupported("CodeCache::_heaps address is unavailable"))?;
        let heaps_pointer = read_remote_u64(memory, heaps_address)?;
        if heaps_pointer == 0 {
            return Ok(Vec::new());
        }
        let mut growable_array = vec![0; offsets.growable_array.size];
        memory
            .read_at(heaps_pointer, &mut growable_array)
            .map_err(|error| HotspotError::target(format!("read CodeCache heaps: {error}")))?;
        let count = read_slice_u32(
            &growable_array,
            offsets.growable_array.length,
            "GrowableArray length",
        )?;
        let data = read_slice_u64(
            &growable_array,
            offsets.growable_array.data,
            "GrowableArray data",
        )?;
        if count == 0 || data == 0 {
            return Ok(Vec::new());
        }
        (data, count)
    };

    if !(1..=16).contains(&heap_count) {
        return Err(HotspotError::unsupported(format!(
            "invalid HotSpot CodeHeap count {heap_count}"
        )));
    }
    let mut pointer_bytes = vec![0; heap_count as usize * 8];
    memory
        .read_at(heap_pointer_address, &mut pointer_bytes)
        .map_err(|error| HotspotError::target(format!("read CodeHeap pointers: {error}")))?;

    let mut result = Vec::with_capacity(heap_count as usize);
    for index in 0..heap_count as usize {
        let heap_pointer = read_slice_u64(&pointer_bytes, index * 8, "CodeHeap pointer")?;
        if heap_pointer == 0 {
            return Ok(Vec::new());
        }
        let mut heap = vec![0; offsets.code_heap.size];
        memory
            .read_at(heap_pointer, &mut heap)
            .map_err(|error| HotspotError::target(format!("read CodeHeap: {error}")))?;
        let segment_shift = read_slice_u32(
            &heap,
            offsets.code_heap.log2_segment_size,
            "CodeHeap segment shift",
        )?;
        if segment_shift >= 64 {
            return Err(HotspotError::unsupported(format!(
                "invalid CodeHeap segment shift {segment_shift}"
            )));
        }
        let code_start = read_slice_u64(
            &heap,
            offsets.code_heap.memory + offsets.virtual_space.low_boundary,
            "CodeHeap code start",
        )?;
        let code_end = read_slice_u64(
            &heap,
            offsets.code_heap.memory + offsets.virtual_space.high_boundary,
            "CodeHeap code end",
        )?;
        let segmap_start = read_slice_u64(
            &heap,
            offsets.code_heap.segmap + offsets.virtual_space.low_boundary,
            "CodeHeap segment map start",
        )?;
        let segmap_end = read_slice_u64(
            &heap,
            offsets.code_heap.segmap + offsets.virtual_space.high_boundary,
            "CodeHeap segment map end",
        )?;
        if code_start == 0 || code_end <= code_start || segmap_end <= segmap_start {
            return Ok(Vec::new());
        }
        result.push(HeapRange {
            code_start,
            code_end,
            segmap_start,
            segmap_end,
            segment_shift,
        });
    }
    Ok(result)
}

fn find_code_blob(
    memory: &RemoteMemory,
    heap_block_offsets: &HeapBlockOffsets,
    heaps: &[HeapRange],
    pc: u64,
) -> Result<u64> {
    let heap = heaps
        .iter()
        .find(|heap| pc >= heap.code_start && pc < heap.code_end)
        .ok_or_else(|| {
            HotspotError::new(
                HotspotSymbolizeStatus::PcOutsideCodeCache,
                "PC is outside the HotSpot CodeCache",
            )
        })?;
    let mut segment = (pc - heap.code_start) >> heap.segment_shift;
    let segment_count = heap.segmap_end - heap.segmap_start;
    if segment >= segment_count {
        return Err(HotspotError::invalid_data(format!(
            "CodeHeap segment {segment} exceeds segment map size {segment_count}"
        )));
    }

    let mut found = false;
    for _ in 0..MAX_SEGMAP_LOOKUPS {
        let address = checked_add(heap.segmap_start, segment, "segment map entry")?;
        let tag = memory
            .read_u8(address)
            .map_err(|error| HotspotError::target(format!("read HotSpot segment map: {error}")))?;
        if tag == 0 {
            found = true;
            break;
        }
        if tag == u8::MAX || tag as u64 > segment {
            return Err(HotspotError::invalid_data(
                "HotSpot CodeBlob was not found in the segment map",
            ));
        }
        segment -= tag as u64;
    }
    if !found {
        return Err(HotspotError::invalid_data(
            "HotSpot segment map lookup exceeded its iteration limit",
        ));
    }
    let segment_offset = segment
        .checked_shl(heap.segment_shift)
        .ok_or_else(|| HotspotError::invalid_data("CodeBlob segment offset overflow"))?;
    let heap_block = checked_add(heap.code_start, segment_offset, "HeapBlock")?;
    let used_address = checked_add(
        heap_block,
        heap_block_offsets.used as u64,
        "HeapBlock used flag",
    )?;
    let used = memory.read_u8(used_address).map_err(|error| {
        HotspotError::target(format!("read HotSpot HeapBlock used flag: {error}"))
    })?;
    if used == 0 {
        return Err(HotspotError::invalid_data(
            "HotSpot CodeHeap block has been freed",
        ));
    }
    let code_blob = checked_add(
        heap_block,
        heap_block_offsets.size as u64,
        "CodeBlob header",
    )?;
    if code_blob < heap.code_start || code_blob >= heap.code_end {
        return Err(HotspotError::invalid_data(
            "resolved CodeBlob is outside its CodeHeap",
        ));
    }
    Ok(code_blob)
}

struct MethodInfo {
    source_file: Arc<str>,
    function_name: Arc<str>,
    bytecode_size: u16,
    _start_line: u32,
    line_table: Arc<[u8]>,
}

impl MethodInfo {
    fn symbolize(&self, mut bytecode_index: u32, unsigned5_x: u8) -> SymbolFrame {
        if bytecode_index >= self.bytecode_size as u32 {
            bytecode_index = 0;
        }
        let source_line = map_bytecode_index_to_line(&self.line_table, unsigned5_x, bytecode_index);
        SymbolFrame {
            function_name: Arc::clone(&self.function_name),
            source_file: Arc::clone(&self.source_file),
            source_line,
            bytecode_index,
        }
    }

    fn cache_weight(&self) -> usize {
        size_of::<Self>()
            .saturating_add(arc_allocation_weight(self.source_file.len()))
            .saturating_add(arc_allocation_weight(self.function_name.len()))
            .saturating_add(arc_allocation_weight(self.line_table.len()))
    }
}

fn arc_allocation_weight(payload: usize) -> usize {
    // Two reference counters plus a conservative two-word allocator/alignment
    // allowance. Shared allocations can consequently be counted more than
    // once, which is preferable to under-accounting the cache budget.
    payload.saturating_add(4 * size_of::<usize>())
}

fn boxed_allocation_weight(payload: usize) -> usize {
    payload.saturating_add(2 * size_of::<usize>())
}

fn hash_map_allocation_weight<K, V>(capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    capacity
        .saturating_mul(size_of::<(K, V)>().saturating_add(2))
        .saturating_add(2 * size_of::<usize>())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RemoteRegion {
    address: u64,
    length: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JitDataLayout {
    metadata: RemoteRegion,
    scopes_data: RemoteRegion,
    scopes_pcs: RemoteRegion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NmethodFingerprint {
    nmethod: u64,
    compile_id: u32,
    entry_bci: Option<i32>,
    name_pointer: u64,
    method_pointer: u64,
    code_start: u64,
    code_end: u64,
    blob_size: Option<u32>,
    data: JitDataLayout,
}

struct NmethodSnapshot {
    fingerprint: NmethodFingerprint,
}

#[derive(Default)]
struct GenerationCache {
    methods: HashMap<u64, Arc<MethodInfo>>,
    symbols: HashMap<u64, Arc<str>>,
    allocations_weight: usize,
}

impl GenerationCache {
    fn insert_symbol(&mut self, address: u64, symbol: Arc<str>) {
        debug_assert!(!self.symbols.contains_key(&address));
        self.allocations_weight = self
            .allocations_weight
            .saturating_add(arc_allocation_weight(symbol.len()));
        self.symbols.insert(address, symbol);
    }

    fn insert_method(&mut self, address: u64, method: Arc<MethodInfo>) {
        debug_assert!(!self.methods.contains_key(&address));
        self.allocations_weight = self
            .allocations_weight
            .saturating_add(arc_allocation_weight(0))
            .saturating_add(method.cache_weight());
        self.methods.insert(address, method);
    }

    fn cache_weight(&self) -> usize {
        self.allocations_weight
            .saturating_add(hash_map_allocation_weight::<u64, Arc<MethodInfo>>(
                self.methods.capacity(),
            ))
            .saturating_add(hash_map_allocation_weight::<u64, Arc<str>>(
                self.symbols.capacity(),
            ))
    }
}

struct JitEntry {
    fingerprint: NmethodFingerprint,
    root_method: Arc<MethodInfo>,
    cache: GenerationCache,
    metadata: Box<[u8]>,
    scopes_data: Box<[u8]>,
    scopes_pcs: Box<[u8]>,
}

impl JitEntry {
    fn cache_weight(&self) -> usize {
        size_of::<Self>()
            .saturating_add(LRU_ENTRY_OVERHEAD)
            .saturating_add(self.cache.cache_weight())
            .saturating_add(boxed_allocation_weight(self.metadata.len()))
            .saturating_add(boxed_allocation_weight(self.scopes_data.len()))
            .saturating_add(boxed_allocation_weight(self.scopes_pcs.len()))
    }
}

fn nmethod_transaction_is_stable(
    before: &NmethodFingerprint,
    after: &NmethodFingerprint,
    expected_blob: u64,
    mapped_blob: u64,
) -> bool {
    before == after && expected_blob == mapped_blob
}

fn stable_decode_error_keeps_jit_entry(status: HotspotSymbolizeStatus) -> bool {
    matches!(
        status,
        HotspotSymbolizeStatus::TargetUnavailable
            | HotspotSymbolizeStatus::UnsupportedJvm
            | HotspotSymbolizeStatus::CodeBlobNotFound
    )
}

fn finish_stable_jit_symbolization(
    cache: &mut JitCache,
    code_blob: u64,
    jit: JitEntry,
    frames: Result<Vec<SymbolFrame>>,
) -> Result<Vec<SymbolFrame>> {
    match frames {
        Ok(frames) => {
            cache.insert(code_blob, jit);
            Ok(frames)
        }
        Err(error) => {
            // The caller has proved that this is still the same nmethod
            // generation. Keep its validated raw metadata and any individually
            // validated Method/Symbol data after a stable decode/read failure,
            // otherwise every sample at a problematic PC would rebuild the
            // complete generation. An observed Method/Symbol mutation is
            // JitDataChanged and must continue to invalidate the generation.
            if stable_decode_error_keeps_jit_entry(error.status) {
                cache.insert(code_blob, jit);
            }
            Err(error)
        }
    }
}

impl PcSymbolizer {
    fn get_symbol(&self, cache: &mut GenerationCache, address: u64) -> Result<Arc<str>> {
        if address == 0 {
            return Ok(Arc::from(""));
        }
        if let Some(value) = cache.symbols.get(&address) {
            return Ok(Arc::clone(value));
        }
        let length_address =
            checked_add(address, self.offsets.symbol.length as u64, "Symbol length")?;
        let length =
            self.memory.read_u16(length_address).map_err(|error| {
                HotspotError::target(format!("read HotSpot Symbol length: {error}"))
            })? as usize;
        if length == 0 {
            return Ok(Arc::from(""));
        }
        if length > MAX_SYMBOL_SIZE {
            return Err(HotspotError::invalid_data(format!(
                "HotSpot Symbol length {length} exceeds the limit"
            )));
        }
        let body_address = checked_add(address, self.offsets.symbol.body as u64, "Symbol body")?;
        let mut bytes = vec![0; length];
        self.memory
            .read_at(body_address, &mut bytes)
            .map_err(|error| HotspotError::target(format!("read HotSpot Symbol body: {error}")))?;
        let length_after = self.memory.read_u16(length_address).map_err(|error| {
            HotspotError::target(format!("re-read HotSpot Symbol length: {error}"))
        })? as usize;
        if length_after != length {
            return Err(HotspotError::new(
                HotspotSymbolizeStatus::JitDataChanged,
                "HotSpot Symbol changed while it was being read",
            ));
        }
        let symbol = decode_hotspot_symbol(&bytes)?;
        let symbol: Arc<str> = Arc::from(symbol);
        cache.insert_symbol(address, Arc::clone(&symbol));
        Ok(symbol)
    }

    fn get_pool_symbol(
        &self,
        cache: &mut GenerationCache,
        constant_pool: u64,
        index: u16,
    ) -> Result<Arc<str>> {
        if index == 0 {
            return Ok(Arc::from(""));
        }
        let entry_offset = self
            .offsets
            .constant_pool
            .size
            .checked_add(index as usize * 8)
            .ok_or_else(|| HotspotError::invalid_data("ConstantPool entry offset overflow"))?;
        let symbol_pointer = self.read_ptr_at(constant_pool, entry_offset)? & !1;
        self.get_symbol(cache, symbol_pointer)
    }

    fn get_method(&self, cache: &mut GenerationCache, address: u64) -> Result<Arc<MethodInfo>> {
        if address == 0 {
            return Err(HotspotError::invalid_data("Method pointer is null"));
        }
        if let Some(method) = cache.methods.get(&address) {
            return Ok(Arc::clone(method));
        }

        let const_method_address = self.read_ptr_at(address, self.offsets.method_const_method)?;
        if const_method_address == 0 {
            return Err(HotspotError::invalid_data("ConstMethod pointer is null"));
        }
        let mut const_method = vec![0; self.offsets.const_method.size];
        self.memory
            .read_at(const_method_address, &mut const_method)
            .map_err(|error| HotspotError::target(format!("read ConstMethod: {error}")))?;
        let constant_pool_address = read_slice_u64(
            &const_method,
            self.offsets.const_method.constants,
            "ConstMethod constants",
        )?;
        if constant_pool_address == 0 {
            return Err(HotspotError::invalid_data("ConstantPool pointer is null"));
        }
        let mut constant_pool = vec![0; self.offsets.constant_pool.size];
        self.memory
            .read_at(constant_pool_address, &mut constant_pool)
            .map_err(|error| HotspotError::target(format!("read ConstantPool: {error}")))?;
        let instance_klass_address = read_slice_u64(
            &constant_pool,
            self.offsets.constant_pool.pool_holder,
            "ConstantPool pool holder",
        )?;
        if instance_klass_address == 0 {
            return Err(HotspotError::invalid_data("InstanceKlass pointer is null"));
        }
        let mut instance_klass = vec![0; self.offsets.instance_klass.size];
        self.memory
            .read_at(instance_klass_address, &mut instance_klass)
            .map_err(|error| HotspotError::target(format!("read InstanceKlass: {error}")))?;

        let source_file = optional_source_file(match self.offsets.source_file {
            SourceFileLayout::ConstantPoolIndex(offset) => {
                let index = read_slice_u16(&constant_pool, offset, "source file index")?;
                self.get_pool_symbol(cache, constant_pool_address, index)
            }
            SourceFileLayout::InstanceKlassIndex(offset) => {
                let index = read_slice_u16(&instance_klass, offset, "source file index")?;
                self.get_pool_symbol(cache, constant_pool_address, index)
            }
            SourceFileLayout::InstanceKlassPointer(offset) => {
                let pointer = read_slice_u64(&instance_klass, offset, "source file pointer")?;
                self.get_symbol(cache, pointer)
            }
        })?;
        let class_pointer = read_slice_u64(
            &instance_klass,
            self.offsets.instance_klass.name,
            "Klass name pointer",
        )?;
        let class_name = self.get_symbol(cache, class_pointer)?;
        let method_name_index = read_slice_u16(
            &const_method,
            self.offsets.const_method.name_index,
            "method name index",
        )?;
        let signature_index = read_slice_u16(
            &const_method,
            self.offsets.const_method.signature_index,
            "method signature index",
        )?;
        let method_name = self.get_pool_symbol(cache, constant_pool_address, method_name_index)?;
        let signature = self.get_pool_symbol(cache, constant_pool_address, signature_index)?;
        let bytecode_size = read_slice_u16(
            &const_method,
            self.offsets.const_method.code_size,
            "ConstMethod bytecode size",
        )?;
        let flags = read_slice_u8(
            &const_method,
            self.offsets.const_method.flags,
            "ConstMethod flags",
        )?;

        let mut line_table = Vec::new();
        let mut start_line = 0;
        if flags & CONST_METHOD_HAS_LINE_NUMBER_TABLE != 0 {
            let line_table_address = checked_add(
                const_method_address,
                self.offsets.const_method.size as u64 + bytecode_size as u64,
                "ConstMethod line table",
            )?;
            line_table =
                read_line_table(&self.memory, line_table_address, self.offsets.unsigned5_x)?;
            start_line = minimum_line_number(&line_table, self.offsets.unsigned5_x);
        }

        let function_name = demangle_java_method(
            class_name.as_ref(),
            method_name.as_ref(),
            signature.as_ref(),
        );
        let const_method_after = self.read_ptr_at(address, self.offsets.method_const_method)?;
        if const_method_after != const_method_address {
            return Err(HotspotError::new(
                HotspotSymbolizeStatus::JitDataChanged,
                "HotSpot Method changed while it was being read",
            ));
        }
        let method = Arc::new(MethodInfo {
            source_file: if source_file.is_empty() {
                Arc::from("Unknown Source")
            } else {
                source_file
            },
            function_name: if function_name.is_empty() {
                Arc::from(format!(
                    "{}.{}",
                    class_name.replace('/', "."),
                    method_name.as_ref()
                ))
            } else {
                Arc::from(function_name)
            },
            bytecode_size,
            _start_line: start_line,
            line_table: Arc::from(line_table),
        });
        cache.insert_method(address, Arc::clone(&method));
        Ok(method)
    }

    fn read_nmethod_snapshot(&mut self, address: u64) -> Result<NmethodSnapshot> {
        self.memory
            .read_at(address, &mut self.nmethod_buffer)
            .map_err(|error| HotspotError::target(format!("read nmethod: {error}")))?;
        let bytes = self.nmethod_buffer.as_ref();
        let compile_id =
            read_slice_u32(bytes, self.offsets.nmethod.compile_id, "nmethod compile ID")?;
        let entry_bci = self
            .offsets
            .nmethod
            .entry_bci
            .map(|offset| read_slice_u32(bytes, offset, "nmethod entry BCI"))
            .transpose()?
            .map(|value| value as i32);
        let method_pointer =
            read_slice_u64(bytes, self.offsets.nmethod.method, "nmethod Method pointer")?;
        let name_pointer =
            read_slice_u64(bytes, self.offsets.code_blob.name, "CodeBlob name pointer")?;
        let (code_start_offset, code_end_offset, code_start_pointer, code_end_pointer) =
            if self.offsets.nmethod_uses_offsets {
                (
                    read_slice_u32(
                        bytes,
                        self.offsets.code_blob.code_begin,
                        "code begin offset",
                    )?,
                    read_slice_u32(bytes, self.offsets.code_blob.code_end, "code end offset")?,
                    0,
                    0,
                )
            } else {
                (
                    0,
                    0,
                    read_slice_u64(
                        bytes,
                        self.offsets.code_blob.code_begin,
                        "code begin pointer",
                    )?,
                    read_slice_u64(bytes, self.offsets.code_blob.code_end, "code end pointer")?,
                )
            };
        let (code_start, code_end) = self.decode_code_range(
            address,
            code_start_offset,
            code_end_offset,
            code_start_pointer,
            code_end_pointer,
        )?;
        let blob_size = self
            .offsets
            .code_blob
            .size
            .map(|offset| read_slice_u32(bytes, offset, "CodeBlob size"))
            .transpose()?;
        let data = self.jit_data_layout(address, bytes)?;

        Ok(NmethodSnapshot {
            fingerprint: NmethodFingerprint {
                nmethod: address,
                compile_id,
                entry_bci,
                name_pointer,
                method_pointer,
                code_start,
                code_end,
                blob_size,
                data,
            },
        })
    }

    fn load_jit_entry(&self, snapshot: &NmethodSnapshot) -> Result<JitEntry> {
        let layout = snapshot.fingerprint.data;
        let metadata = self.read_jit_region(layout.metadata, "nmethod metadata")?;
        let scopes_data = self.read_jit_region(layout.scopes_data, "nmethod scopes data")?;
        let scopes_pcs = self.read_jit_region(layout.scopes_pcs, "nmethod scopes PCs")?;
        let mut cache = GenerationCache::default();
        let root_method = self.get_method(&mut cache, snapshot.fingerprint.method_pointer)?;
        Ok(JitEntry {
            fingerprint: snapshot.fingerprint,
            root_method,
            cache,
            metadata,
            scopes_data,
            scopes_pcs,
        })
    }

    fn read_jit_region(&self, region: RemoteRegion, name: &str) -> Result<Box<[u8]>> {
        let mut bytes = vec![0; region.length];
        self.memory
            .read_at(region.address, &mut bytes)
            .map_err(|error| HotspotError::target(format!("read {name}: {error}")))?;
        Ok(bytes.into_boxed_slice())
    }

    fn jit_data_layout(&self, address: u64, nmethod: &[u8]) -> Result<JitDataLayout> {
        if self.offsets.nmethod.immutable_data.is_none() {
            self.legacy_jit_data_layout(address, nmethod)
        } else {
            self.modern_jit_data_layout(address, nmethod)
        }
    }

    fn legacy_jit_data_layout(&self, address: u64, nmethod: &[u8]) -> Result<JitDataLayout> {
        let metadata_field =
            self.offsets.nmethod.metadata_offset.ok_or_else(|| {
                HotspotError::unsupported("nmethod metadata offset is unavailable")
            })?;
        let dependencies_field = self.offsets.nmethod.dependencies_offset.ok_or_else(|| {
            HotspotError::unsupported("nmethod dependencies offset is unavailable")
        })?;
        let metadata_offset = read_slice_u32(nmethod, metadata_field, "metadata offset")? as usize;
        let scopes_data_offset = if self.offsets.nmethod_uses_offsets {
            read_slice_u32(
                nmethod,
                self.offsets.nmethod.scopes_data_offset,
                "scopes data offset",
            )? as usize
        } else {
            let pointer = read_slice_u64(
                nmethod,
                self.offsets.nmethod.scopes_data_offset,
                "scopes data pointer",
            )?;
            pointer
                .checked_sub(address)
                .ok_or_else(|| HotspotError::invalid_data("scopes data pointer precedes nmethod"))?
                as usize
        };
        let scopes_pcs_offset = read_slice_u32(
            nmethod,
            self.offsets.nmethod.scopes_pcs_offset,
            "scopes PCs offset",
        )? as usize;
        let dependencies_offset =
            read_slice_u32(nmethod, dependencies_field, "dependencies offset")? as usize;
        self.make_jit_data_layout(
            address,
            metadata_offset,
            scopes_data_offset,
            scopes_pcs_offset,
            dependencies_offset,
        )
    }

    fn make_jit_data_layout(
        &self,
        address: u64,
        metadata_offset: usize,
        scopes_data_offset: usize,
        scopes_pcs_offset: usize,
        end_offset: usize,
    ) -> Result<JitDataLayout> {
        if metadata_offset > scopes_data_offset
            || scopes_data_offset > scopes_pcs_offset
            || scopes_pcs_offset > end_offset
        {
            return Err(HotspotError::invalid_data(format!(
                "unexpected nmethod layout: {metadata_offset} <= {scopes_data_offset} <= {scopes_pcs_offset} <= {end_offset}"
            )));
        }
        let total = end_offset - metadata_offset;
        if total >= MAX_METADATA_SIZE {
            return Err(HotspotError::invalid_data(format!(
                "nmethod metadata region is too large: {total} bytes"
            )));
        }
        Ok(JitDataLayout {
            metadata: RemoteRegion {
                address: checked_add(address, metadata_offset as u64, "nmethod metadata")?,
                length: scopes_data_offset - metadata_offset,
            },
            scopes_data: RemoteRegion {
                address: checked_add(address, scopes_data_offset as u64, "nmethod scopes data")?,
                length: scopes_pcs_offset - scopes_data_offset,
            },
            scopes_pcs: RemoteRegion {
                address: checked_add(address, scopes_pcs_offset as u64, "nmethod scopes PCs")?,
                length: end_offset - scopes_pcs_offset,
            },
        })
    }

    fn modern_jit_data_layout(&self, address: u64, nmethod: &[u8]) -> Result<JitDataLayout> {
        let (metadata_pointer, metadata_size) =
            if let Some(mutable_data_field) = self.offsets.code_blob.mutable_data {
                let relocation_field = self.offsets.code_blob.relocation_size.ok_or_else(|| {
                    HotspotError::unsupported("CodeBlob relocation size is unavailable")
                })?;
                let mutable_size_field =
                    self.offsets.code_blob.mutable_data_size.ok_or_else(|| {
                        HotspotError::unsupported("CodeBlob mutable data size is unavailable")
                    })?;
                let relocation_size =
                    read_slice_u32(nmethod, relocation_field, "relocation size")? as usize;
                let mutable_data_size =
                    read_slice_u32(nmethod, mutable_size_field, "mutable data size")? as usize;
                if relocation_size > mutable_data_size {
                    return Err(HotspotError::invalid_data(
                        "relocation data exceeds mutable data",
                    ));
                }
                let mutable_pointer =
                    read_slice_u64(nmethod, mutable_data_field, "mutable data pointer")?;
                (
                    checked_add(mutable_pointer, relocation_size as u64, "nmethod metadata")?,
                    mutable_data_size - relocation_size,
                )
            } else {
                let code_end =
                    read_slice_u32(nmethod, self.offsets.code_blob.code_end, "code end offset")?
                        as usize;
                let metadata_field = self.offsets.nmethod.metadata_offset.ok_or_else(|| {
                    HotspotError::unsupported("nmethod metadata offset is unavailable")
                })?;
                let metadata_delta =
                    read_slice_u16(nmethod, metadata_field, "metadata offset")? as usize;
                let metadata_offset = code_end.checked_add(metadata_delta).ok_or_else(|| {
                    HotspotError::invalid_data("nmethod metadata offset overflow")
                })?;
                let code_blob_size_field = self.offsets.code_blob.size.ok_or_else(|| {
                    HotspotError::unsupported("CodeBlob size field is unavailable")
                })?;
                let code_blob_size =
                    read_slice_u32(nmethod, code_blob_size_field, "CodeBlob size")? as usize;
                if metadata_offset > code_blob_size {
                    return Err(HotspotError::invalid_data(
                        "nmethod metadata begins after CodeBlob end",
                    ));
                }
                (
                    checked_add(address, metadata_offset as u64, "nmethod metadata")?,
                    code_blob_size - metadata_offset,
                )
            };
        if metadata_size >= MAX_METADATA_SIZE {
            return Err(HotspotError::invalid_data(format!(
                "nmethod metadata is too large: {metadata_size} bytes"
            )));
        }

        let immutable_pointer_field = self.offsets.nmethod.immutable_data.unwrap();
        let immutable_size_field = self
            .offsets
            .nmethod
            .immutable_data_size
            .ok_or_else(|| HotspotError::unsupported("immutable data size is unavailable"))?;
        let immutable_pointer =
            read_slice_u64(nmethod, immutable_pointer_field, "immutable data pointer")?;
        let mut immutable_size =
            read_slice_u32(nmethod, immutable_size_field, "immutable data size")? as usize;
        if let Some(ref_count_field) = self.offsets.nmethod.immutable_data_ref_count_offset {
            let ref_count_offset =
                read_slice_u32(nmethod, ref_count_field, "immutable ref count offset")? as usize;
            immutable_size = immutable_size.min(ref_count_offset);
        }
        if immutable_size >= MAX_METADATA_SIZE {
            return Err(HotspotError::invalid_data(format!(
                "immutable data is too large: {immutable_size} bytes"
            )));
        }
        let scopes_pcs_offset = read_slice_u32(
            nmethod,
            self.offsets.nmethod.scopes_pcs_offset,
            "scopes PCs offset",
        )? as usize;
        let scopes_data_offset = read_slice_u32(
            nmethod,
            self.offsets.nmethod.scopes_data_offset,
            "scopes data offset",
        )? as usize;
        if scopes_pcs_offset > scopes_data_offset || scopes_data_offset > immutable_size {
            return Err(HotspotError::invalid_data(format!(
                "unexpected immutable data layout: {scopes_pcs_offset}, {scopes_data_offset}, {immutable_size}"
            )));
        }

        Ok(JitDataLayout {
            metadata: RemoteRegion {
                address: metadata_pointer,
                length: metadata_size,
            },
            scopes_data: RemoteRegion {
                address: checked_add(
                    immutable_pointer,
                    scopes_data_offset as u64,
                    "immutable scopes data",
                )?,
                length: immutable_size - scopes_data_offset,
            },
            scopes_pcs: RemoteRegion {
                address: checked_add(
                    immutable_pointer,
                    scopes_pcs_offset as u64,
                    "immutable scopes PCs",
                )?,
                length: scopes_data_offset - scopes_pcs_offset,
            },
        })
    }

    fn symbolize_jit(&self, jit: &mut JitEntry, pc_delta: i32) -> Result<Vec<SymbolFrame>> {
        let pc_desc = &self.offsets.pc_desc;
        if pc_desc.size == 0
            || pc_desc.pc_offset.saturating_add(4) > pc_desc.size
            || pc_desc.scope_decode_offset.saturating_add(4) > pc_desc.size
        {
            return Err(HotspotError::unsupported("invalid PcDesc layout"));
        }
        let mut scope_offset = find_scope_decode_offset(&jit.scopes_pcs, pc_desc, pc_delta)?;
        if scope_offset == 0 {
            return Ok(vec![jit.root_method.symbolize(0, self.offsets.unsigned5_x)]);
        }

        let mut frames = Vec::new();
        let mut maximum_offset = jit.scopes_data.len() as u32;
        for _ in 0..MAX_INLINE_SCOPES {
            if scope_offset == 0 || scope_offset >= maximum_offset {
                break;
            }
            maximum_offset = scope_offset;
            let mut decoder = Unsigned5Decoder::new(
                &jit.scopes_data[scope_offset as usize..],
                self.offsets.unsigned5_x,
            );
            scope_offset = decoder.get_unsigned()?;
            let method_index = decoder.get_unsigned()?;
            let mut bytecode_index = decoder.get_unsigned()?;
            bytecode_index = bytecode_index.saturating_sub(1);
            if method_index == 0 {
                continue;
            }
            let metadata_offset = (method_index as usize - 1)
                .checked_mul(8)
                .ok_or_else(|| HotspotError::invalid_data("metadata index overflow"))?;
            let method_pointer =
                read_slice_u64(&jit.metadata, metadata_offset, "inlined Method pointer")?;
            let method = self.get_method(&mut jit.cache, method_pointer)?;
            frames.push(method.symbolize(bytecode_index, self.offsets.unsigned5_x));
        }
        if frames.is_empty() {
            frames.push(jit.root_method.symbolize(0, self.offsets.unsigned5_x));
        }
        Ok(frames)
    }
}

// HotSpot's pc_desc_near() maps a PC to the first PcDesc at or after it. A
// PcDesc represents the half-open instruction interval following the previous
// descriptor, i.e. (previous_pc, current_pc]. Choosing the descriptor before
// the sampled PC loses the ScopeDesc chain and therefore all inlined frames.
fn find_scope_decode_offset(
    scopes_pcs: &[u8],
    pc_desc: &PcDescOffsets,
    pc_delta: i32,
) -> Result<u32> {
    let mut index = 0usize;
    while index.saturating_add(pc_desc.size) <= scopes_pcs.len() {
        let candidate = read_slice_u32(scopes_pcs, index + pc_desc.pc_offset, "PcDesc PC")? as i32;
        if candidate >= pc_delta {
            return read_slice_u32(
                scopes_pcs,
                index + pc_desc.scope_decode_offset,
                "PcDesc scope offset",
            );
        }
        index += pc_desc.size;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jit_entry(metadata_size: usize) -> JitEntry {
        let region = RemoteRegion {
            address: 0,
            length: 0,
        };
        JitEntry {
            fingerprint: NmethodFingerprint {
                nmethod: 0,
                compile_id: 0,
                entry_bci: None,
                name_pointer: 0,
                method_pointer: 0,
                code_start: 0,
                code_end: 0,
                blob_size: None,
                data: JitDataLayout {
                    metadata: region,
                    scopes_data: region,
                    scopes_pcs: region,
                },
            },
            root_method: Arc::new(MethodInfo {
                source_file: Arc::from(""),
                function_name: Arc::from(""),
                bytecode_size: 0,
                _start_line: 0,
                line_table: Arc::from([]),
            }),
            cache: GenerationCache::default(),
            metadata: vec![0; metadata_size].into_boxed_slice(),
            scopes_data: Box::default(),
            scopes_pcs: Box::default(),
        }
    }

    #[test]
    fn jit_cache_gauges_track_lifecycle() {
        let mut first = JitCache::new(1, usize::MAX);
        let mut second = JitCache::new(1, usize::MAX);

        first.insert(1, jit_entry(10));
        first.publish_stats();
        assert_eq!(
            hotspot_jit_cache_stats(),
            HotspotJitCacheStats {
                entries: 1,
                budget_bytes: first.bytes as u64,
            },
        );

        second.insert(2, jit_entry(20));
        second.publish_stats();

        let mut updated = first.take(1).unwrap();
        updated.metadata = vec![0; 30].into_boxed_slice();
        first.insert(1, updated);
        first.publish_stats();
        assert_eq!(
            hotspot_jit_cache_stats(),
            HotspotJitCacheStats {
                entries: 2,
                budget_bytes: (first.bytes + second.bytes) as u64,
            },
        );

        first.insert(3, jit_entry(40));
        first.publish_stats();
        assert!(!first.entries.contains(&1));
        assert_eq!(
            hotspot_jit_cache_stats(),
            HotspotJitCacheStats {
                entries: 2,
                budget_bytes: (first.bytes + second.bytes) as u64,
            },
        );

        drop(first);
        assert_eq!(
            hotspot_jit_cache_stats(),
            HotspotJitCacheStats {
                entries: 1,
                budget_bytes: second.bytes as u64,
            },
        );
        drop(second);
        assert_eq!(hotspot_jit_cache_stats(), HotspotJitCacheStats::default());
    }
}
