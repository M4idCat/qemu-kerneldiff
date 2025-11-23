# scripts/tracetool/backend/lktrace.py
__author__     = "yang pang"
__copyright__  = "Copyright 2024, yang pang"
__license__    = "GPL version 2"

from tracetool import out

PUBLIC = True

def generate_h_begin(events, group):
    out('#include "qemu/osdep.h"',
        '#include "qemu/log.h"',
        '')
    for event in events:
        out('void _nocheck__trace_%(name)s(%(args)s);',
            name=event.name,
            args=event.args)
    out('')

def generate_h(event, group):
    out('    _nocheck__trace_%(name)s(%(args)s);',
        name=event.name,
        args=", ".join(event.args.names()))

def generate_c_begin(events, group):
    out('#include "qemu/osdep.h"',
        '#include "qemu/log.h"',
        '#include "trace/control.h"')
    if group == "target_riscv":
        out('#include "target/riscv/syscall_trace.h"')
    out('')

def generate_c(event, group):
    out('void _nocheck__trace_%(name)s(%(args)s)',
        '{',
        '    if (!lk_trace_shm_enabled()) { return; }',
        name=event.name,
        args=event.args)

    if event.name == "riscv_syscall_return":
        # Special handling for syscall return
        # Arguments: cs, scause, epc, a0-a7, usp, orig_a0, satp, tp, sscratch
        out('    trace_event_t evt;',
            '    lk_trace_init(&evt);',
            '    evt.inout = 1;',
            '    evt.cause = scause;',
            '    evt.epc = epc;',
            '    evt.ax[0] = a0;',
            '    evt.ax[1] = a1;',
            '    evt.ax[2] = a2;',
            '    evt.ax[3] = a3;',
            '    evt.ax[4] = a4;',
            '    evt.ax[5] = a5;',
            '    evt.ax[6] = a6;',
            '    evt.ax[7] = a7;',
            '    evt.usp = usp;',
            '    evt.orig_a0 = orig_a0;',
            '    evt.satp = satp;',
            '    evt.tp = tp;',
            '    evt.sscratch = sscratch;',
            '',
            '    FILE *f = lk_trace_trylock();',
            '    long offset = lk_trace_head(f);',
            '    handle_payload_out((CPUState *)cs, &evt, f);',
            '    lk_trace_submit(offset, &evt, f);',
            '    lk_trace_unlock(f);',
            '}')
        return

    if event.name == "riscv_syscall_entry":
        # Special handling for syscall entry
        # Arguments: cs, scause, epc, a0-a7, usp, satp, tp, sscratch
        out('    trace_event_t evt;',
            '    lk_trace_init(&evt);',
            '    evt.inout = 0;',
            '    evt.cause = scause;',
            '    evt.epc = epc;',
            '    evt.ax[0] = a0;',
            '    evt.ax[1] = a1;',
            '    evt.ax[2] = a2;',
            '    evt.ax[3] = a3;',
            '    evt.ax[4] = a4;',
            '    evt.ax[5] = a5;',
            '    evt.ax[6] = a6;',
            '    evt.ax[7] = a7;',
            '    evt.usp = usp;',
            '    evt.satp = satp;',
            '    evt.tp = tp;',
            '    evt.sscratch = sscratch;',
            '',
            '    FILE *f = lk_trace_trylock();',
            '    long offset = lk_trace_head(f);',
            '    handle_payload_in((CPUState *)cs, &evt, f);',
            '    lk_trace_submit(offset, &evt, f);',
            '    lk_trace_unlock(f);',
            '}')
        return

    # 1. Initialize Trace Event structure
    out('    trace_event_t __evt;',
        '    lk_trace_init(&__evt);',
        # Use 'cause' field to store the Event ID
        '    __evt.cause = %(event_id)s;', 
        event_id="_TRACE_" + event.name.upper() + "_EVENT.id")

    # 2. Serialize arguments as payloads
    i = 0
    for type_, name in event.args:
        if type_ == 'const char *' or type_ == 'char *':
            out('    size_t len_%(name)s = %(name)s ? strlen(%(name)s) : 0;',
                '    lk_trace_payload(%(index)d, &__evt, %(name)s, len_%(name)s, NULL);',
                name=name, index=i)
        elif type_.endswith('*') or type_ == 'void *':
             # Pointer types
            out('    uint64_t val_%(name)s = (uintptr_t)%(name)s;',
                '    lk_trace_payload(%(index)d, &__evt, &val_%(name)s, sizeof(uint64_t), NULL);',
                name=name, index=i)
        else:
            # Basic types (int, long, bool, etc.)
            out('    uint64_t val_%(name)s = (uint64_t)%(name)s;',
                '    lk_trace_payload(%(index)d, &__evt, &val_%(name)s, sizeof(uint64_t), NULL);',
                name=name, index=i)
        i += 1

    # 3. Submit to SHM
    out('    lk_trace_submit(0, &__evt, NULL);',
        '}',
        '')

def generate_h_backend_dstate(event, group):
    out('    trace_event_get_state_dynamic_by_id(%(event_id)s) || \\',
        event_id="TRACE_" + event.name.upper())