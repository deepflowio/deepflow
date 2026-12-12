/*
 * Copyright (c) 2024 Yunshan Networks
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Remote memory reading utilities for reading process memory.
//!
//! This module provides efficient remote memory reading capabilities using
//! process_vm_readv system call on Linux, which allows reading memory from
//! another process without needing to open /proc/pid/mem files.

use std::io;
use std::mem;

use libc::{c_void, iovec, pid_t, process_vm_readv};

use crate::error::Result;

/// A reader for remote process memory using process_vm_readv.
///
/// This provides efficient zero-copy memory reading from remote processes,
/// which is essential for V8/Node.js symbolization where we need to read
/// JavaScript heap objects from the target process.
pub struct RemoteMemory {
    pid: pid_t,
}

impl RemoteMemory {
    /// Create a new remote memory reader for the given process ID.
    pub fn new(pid: u32) -> Self {
        Self { pid: pid as pid_t }
    }

    /// Read memory from the remote process at the given address.
    ///
    /// # Arguments
    /// * `address` - Remote memory address to read from
    /// * `buffer` - Local buffer to read data into
    ///
    /// # Returns
    /// Number of bytes actually read, or an error.
    pub fn read_at(&self, address: u64, buffer: &mut [u8]) -> Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let local_iov = iovec {
            iov_base: buffer.as_mut_ptr() as *mut c_void,
            iov_len: buffer.len(),
        };

        let remote_iov = iovec {
            iov_base: address as *mut c_void,
            iov_len: buffer.len(),
        };

        // SAFETY: This unsafe call to process_vm_readv is safe because:
        // 1. Local buffer safety:
        //    - `local_iov.iov_base` points to valid memory from `buffer.as_mut_ptr()`
        //    - `local_iov.iov_len` equals `buffer.len()`, ensuring no buffer overflow
        //    - Rust's borrow checker guarantees the buffer remains valid during this call
        //    - No other code can access the buffer (exclusive mutable borrow)
        // 2. Parameter validity:
        //    - `&local_iov` and `&remote_iov` are valid stack references
        //    - Both iov counts are 1, matching the single iovec structures provided
        //    - `self.pid` is a valid process ID (u32 -> pid_t conversion is safe)
        // 3. Error handling:
        //    - System call failures are properly handled via return value checking
        //    - Remote address validity is not guaranteed, but failures are converted to Rust errors
        //    - No undefined behavior occurs even if remote memory is inaccessible
        let bytes_read = unsafe {
            process_vm_readv(
                self.pid,
                &local_iov as *const iovec,
                1, // local iov count
                &remote_iov as *const iovec,
                1, // remote iov count
                0, // flags
            )
        };

        if bytes_read < 0 {
            return Err(io::Error::last_os_error().into());
        }

        if bytes_read as usize != buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "Short read from PID {} at 0x{:x}: got {} of {} bytes",
                    self.pid,
                    address,
                    bytes_read,
                    buffer.len()
                ),
            )
            .into());
        }

        Ok(bytes_read as usize)
    }

    /// Read a value of type T from the remote process.
    ///
    /// This function reads sizeof(T) bytes from the remote process and interprets them as type T.
    /// It uses mem::zeroed() to create the initial value, which requires careful type selection.
    ///
    /// # Safety
    /// The caller must ensure that:
    /// - The address is valid and aligned for type T
    /// - Reading sizeof(T) bytes from address is safe
    /// - The memory layout of T is compatible between processes
    ///
    /// ## How callers ensure safety when calling read_value<T>:
    ///
    /// ### 1. Type Safety (mem::zeroed() compatibility)
    /// Callers only use primitive types (u8, u16, u32, u64, i8, i16, i32, i64) for T,
    /// which are always safe for mem::zeroed(). Types like bool, char, enums, NonNull<T>,
    /// references, and function pointers are never used.
    ///
    /// ### 2. Address Validity and Alignment
    /// Callers validate addresses through multiple layers:
    /// - eBPF pre-validation: addresses originate from kernel-verified stack unwinding
    /// - Object tag validation: V8 heap object tags are checked before dereferencing
    /// - Known safe offsets: field addresses are computed from validated base addresses
    ///   plus compile-time constant offsets from V8 internal structure analysis
    ///
    /// ### 3. Memory Layout Compatibility
    /// Callers use version-specific offset tables (e.g., V8_11_OFFSETS, V8_12_OFFSETS)
    /// to ensure the memory layout matches between the profiler and target process.
    /// The target process architecture is assumed to match (same endianness, pointer size).
    ///
    /// ### 4. Error Handling
    /// All read_value calls propagate errors via Result, allowing callers to handle
    /// failures gracefully (e.g., return unknown frame info) rather than causing
    /// undefined behavior.
    ///
    /// ## Why not validate internally?
    /// - **Performance**: This is a hot path called thousands of times per second
    /// - **Context**: Callers have better domain knowledge for validation
    /// - **Flexibility**: Different use cases have different safety requirements
    /// - **Technical limits**: Some checks (like remote address validity) are impossible
    ///   without actually performing the read operation
    pub unsafe fn read_value<T>(&self, address: u64) -> Result<T>
    where
        T: Copy,
    {
        // SAFETY: This function is marked unsafe because the caller must ensure:
        // 1. Type T safety with mem::zeroed():
        //    - T must be a type where all-zero bytes represent a valid value
        //    - This is safe for primitive types (u8, u16, u32, u64, i8, i16, i32, i64, f32, f64)
        //    - This is NOT safe for types like bool, char, enums, or types with invalid bit patterns
        // 2. Remote memory layout compatibility:
        //    - The remote process must have the same memory layout for type T
        //    - Same endianness, same size, same alignment requirements
        //    - This is typically guaranteed when reading from the same architecture
        // 3. Address validity and alignment:
        //    - `address` must point to valid memory in the remote process
        //    - `address` must be properly aligned for type T
        //    - The remote process must have at least sizeof(T) bytes available at `address`
        let mut value: T = mem::zeroed();

        // SAFETY: Creating a slice from a single T value is safe because:
        // - `&mut value` points to valid, initialized memory (stack allocated)
        // - The slice length exactly matches the size of T
        // - The memory remains valid for the duration of read_at call
        // - T: Copy ensures no Drop implementation that could be affected by the raw bytes
        let buffer =
            std::slice::from_raw_parts_mut(&mut value as *mut T as *mut u8, mem::size_of::<T>());
        self.read_at(address, buffer)?;
        Ok(value)
    }

    /// Read a u64 value from the remote process.
    pub fn read_u64(&self, address: u64) -> Result<u64> {
        unsafe { self.read_value::<u64>(address) }
    }

    /// Read a u32 value from the remote process.
    pub fn read_u32(&self, address: u64) -> Result<u32> {
        unsafe { self.read_value::<u32>(address) }
    }

    /// Read a u16 value from the remote process.
    pub fn read_u16(&self, address: u64) -> Result<u16> {
        unsafe { self.read_value::<u16>(address) }
    }

    /// Read a u8 value from the remote process.
    pub fn read_u8(&self, address: u64) -> Result<u8> {
        unsafe { self.read_value::<u8>(address) }
    }

}
