use std::io::{ErrorKind, Read, Result};
use std::thread;
use std::time::Duration;
use crate::event::parse_event;
use crate::sysno::MAX_SYSCALL_NBR;

const BACKOFF: Duration = Duration::from_millis(1);

pub(crate) fn analyse<R: Read>(reader: &mut R, follow: bool) -> Result<()> {
    loop {
        match parse_event(reader, 0) {
            Ok(evt) => {
                println!(
                    "tid: {:#x} -> ({})[{:#x}, {:#x}, {}]; pid: {:#x}",
                    evt.head.sscratch,
                    evt.head.inout,
                    evt.head.cause,
                    evt.head.epc,
                    evt.head.ax[7],
                    evt.head.satp
                );
                assert!(evt.head.ax[7] < MAX_SYSCALL_NBR);
            }
            Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => {
                if follow {
                    thread::sleep(BACKOFF);
                    continue;
                }
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
