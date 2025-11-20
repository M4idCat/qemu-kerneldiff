use std::ffi::CString;
use std::io::{self, Read};
use std::mem;
use std::os::fd::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

#[repr(C)]
struct LkTraceShmHeader {
    magic: u32,
    version: u32,
    size: u64,
    head: AtomicU64,
    tail: AtomicU64,
}

pub struct ShmReader {
    fd: RawFd,
    header: *mut LkTraceShmHeader,
    data: *mut u8,
    mapped_len: usize,
    tail: u64,
    blocking: bool,
}

impl ShmReader {
    pub fn open(name: &str, blocking: bool) -> io::Result<Self> {
        let cname = CString::new(name)?;
        let fd = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDWR, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Map the entire region first, then learn the payload size.
        let mut st = std::mem::MaybeUninit::uninit();
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd); }
            return Err(err);
        }
        let mapped_len = unsafe { st.assume_init().st_size as usize };
        let header = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mapped_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if header == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd); }
            return Err(err);
        }

        let header = header as *mut LkTraceShmHeader;
        let data = unsafe { (header as *mut u8).add(mem::size_of::<LkTraceShmHeader>()) };
        let magic = unsafe { (*header).magic };
        if magic != 0xABCD {
            unsafe {
                libc::munmap(header as *mut _, mapped_len);
                libc::close(fd);
            }
            return Err(io::Error::new(io::ErrorKind::InvalidData,
                format!("unexpected shm magic {:#x}", magic)));
        }
        let tail = unsafe { (*header).tail.load(Ordering::Acquire) };
        Ok(Self {
            fd,
            header,
            data,
            mapped_len,
            tail,
            blocking,
        })
    }

    fn capacity(&self) -> usize {
        unsafe { (*self.header).size as usize }
    }

    fn head(&self) -> u64 {
        unsafe { (*self.header).head.load(Ordering::Acquire) }
    }

    fn advance_tail(&mut self, bytes: u64) {
        self.tail += bytes;
        unsafe { (*self.header).tail.store(self.tail, Ordering::Release) };
    }

    fn copy_from_ring(&self, mut logical_off: u64, dst: &mut [u8]) {
        let cap = self.capacity();
        let mut done = 0;
        while done < dst.len() {
            let phys = (logical_off % cap as u64) as usize;
            let chunk = dst.len() - done;
            let avail = cap - phys;
            let take = chunk.min(avail);
            unsafe {
                ptr::copy_nonoverlapping(
                    self.data.add(phys),
                    dst.as_mut_ptr().add(done),
                    take,
                );
            }
            done += take;
            logical_off += take as u64;
        }
    }
}

/// Implement `Read` so the existing `BufReader` + `parse_event` pipeline works.
impl Read for ShmReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut copied = 0usize;
        while copied < buf.len() {
            let available = (self.head() - self.tail) as usize;
            if available == 0 {
                if copied > 0 || !self.blocking {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
                continue;
            }
            let want = buf.len() - copied;
            let take = want.min(available);
            self.copy_from_ring(self.tail, &mut buf[copied..copied + take]);
            self.advance_tail(take as u64);
            copied += take;
        }
        Ok(copied)
    }
}

impl Drop for ShmReader {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.header as *mut _, self.mapped_len);
            libc::close(self.fd);
        }
    }
}