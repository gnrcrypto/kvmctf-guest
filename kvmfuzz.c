/*
 * kvmfuzz.c - kvmCTF in-guest KVM API fuzzer (slot 2026-11-30 20:00Z onward)
 *
 * Purpose: run inside the kvmCTF guest (root) against the guest's /dev/kvm.
 * Every ioctl is serviced by the HOST kernel's KVM module (6.18.54), so any
 * host-side memory-safety fault is a live kvmCTF finding. The two crown ops:
 *   - KVM_SET_MSRS with byte-built 16-byte entries (u32 index, u32 reserved,
 *     u64 data) - fixed relative to the earlier kvm_msrs.indices compile error.
 *   - KVM_SET_NESTED_STATE with arbitrary vmcs12 bytes: drives the entire
 *     vmx_set_nested_state -> copy_vmcs12 -> (with KVM_RUN) prepare_vmcs02
 *     nested surface WITHOUT needing real L1 nested-virt code.
 *
 * Build (in guest, after `apt install gcc`):  gcc -O2 -o kvmfuzz kvmfuzz.c
 * Run:    ./kvmfuzz [n_vms] [iters_per_vm] [seed]
 * Default: 5 VMs x 200000 iterations, seeded from time.
 *
 * Crash semantics: a HOST fault kills the whole guest => the SSH/console
 * session DIES. That session death IS the signal (record the last heartbeat
 * line of each child + elapsed time; reconnect once; do not loop the exact
 * same seed in the same way - vary the seed to bisect the op).
 * All UAPI structs are embedded verbatim from v6.18.54 headers
 * (include/uapi/linux/kvm.h + arch/x86/include/uapi/asm/kvm.h) so the guest
 * does not need matching kernel headers and ioctl size-encoding is exact.
 *
 * v1.1 (2026-11-30): (1) op_set_nested_state buffer enlarged to cover the
 * full datasz range (0..0x20FF) - v1.0 could heap-overflow by up to 191
 * bytes and self-abort the child with SIGABRT (seen at seeds 1006/1009/
 * 1024/1025; those aborts were a fuzzer bug, NOT a kernel finding).
 * (2) on_fatal() diagnostics: a child abort/segv now prints
 * "[vmN] FATAL sig=... iter=... opbucket=...". RNG stream unchanged, so
 * v1.0 seed runs remain comparable and aborted-seed tails can be rerun.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>

/* ------------------------------------------------------------------ */
/* UAPI constants (linux/kvm.h, v6.18.54)                              */
/* ------------------------------------------------------------------ */

#define KVMIO 0xAE

#define KVM_API_VERSION 12
#define KVM_GET_API_VERSION       _IO(KVMIO, 0x00)
#define KVM_CREATE_VM             _IO(KVMIO, 0x01)
#define KVM_CREATE_VCPU           _IO(KVMIO, 0x41)
#define KVM_SET_USER_MEMORY_REGION _IOW(KVMIO, 0x46, struct kvm_userspace_memory_region)
#define KVM_RUN                   _IO(KVMIO, 0x80)
#define KVM_SET_REGS              _IOW(KVMIO, 0x82, struct kvm_regs)
#define KVM_GET_REGS              _IOR(KVMIO, 0x81, struct kvm_regs)
#define KVM_SET_SREGS             _IOW(KVMIO, 0x84, struct kvm_sregs)
#define KVM_TRANSLATE             _IOWR(KVMIO, 0x85, struct kvm_translation)
#define KVM_SET_MSRS              _IOW(KVMIO, 0x89, struct kvm_msrs)
#define KVM_SET_FPU               _IOW(KVMIO, 0x8d, struct kvm_fpu)
#define KVM_SET_LAPIC             _IOW(KVMIO, 0x8f, struct kvm_lapic_state)
#define KVM_SET_CPUID2            _IOW(KVMIO, 0x90, struct kvm_cpuid2)
#define KVM_SET_VCPU_EVENTS       _IOW(KVMIO, 0xa0, struct kvm_vcpu_events)
#define KVM_SET_PIT2              _IOW(KVMIO, 0xa0, struct kvm_pit_state2)
#define KVM_CREATE_IRQCHIP        _IO(KVMIO, 0x60)
#define KVM_IRQ_LINE              _IOW(KVMIO, 0x61, struct kvm_irq_level)
#define KVM_SET_IRQCHIP           _IOR(KVMIO, 0x63, struct kvm_irqchip)
#define KVM_SET_GSI_ROUTING       _IOW(KVMIO, 0x6a, struct kvm_irq_routing)
#define KVM_SET_CLOCK             _IOW(KVMIO, 0x7b, struct kvm_clock_data)
#define KVM_SET_TSC_KHZ           _IO(KVMIO, 0xa2)
#define KVM_GET_NESTED_STATE      _IOWR(KVMIO, 0xbe, struct kvm_nested_state)
#define KVM_SET_NESTED_STATE      _IOW(KVMIO, 0xbf, struct kvm_nested_state)

#define KVM_MEM_LOG_DIRTY_PAGES   (1UL << 0)
#define KVM_MEM_READONLY          (1UL << 1)

#define KVM_STATE_NESTED_FORMAT_VMX 0
#define KVM_STATE_NESTED_VMX_VMCS_SIZE 0x1000

/* ------------------------------------------------------------------ */
/* UAPI structs (asm-x86/kvm.h + linux/kvm.h, v6.18.54, verbatim)      */
/* ------------------------------------------------------------------ */

struct kvm_regs {
	uint64_t rax, rbx, rcx, rdx;
	uint64_t rsi, rdi, rsp, rbp;
	uint64_t r8, r9, r10, r11;
	uint64_t r12, r13, r14, r15;
	uint64_t rip, rflags;
};

struct kvm_segment {
	uint64_t base;
	uint32_t limit;
	uint16_t selector;
	uint8_t type;
	uint8_t present, dpl, db, s, l, g, avl;
	uint8_t unusable;
	uint8_t padding;
};

struct kvm_dtable {
	uint64_t base;
	uint16_t limit;
	uint16_t padding[3];
};

struct kvm_sregs {
	struct kvm_segment cs, ds, es, fs, gs, ss;
	struct kvm_segment tr, ldt;
	struct kvm_dtable gdt, idt;
	uint64_t cr0, cr2, cr3, cr4;
	uint64_t cr8;
	uint64_t efer;
	uint64_t apic_base;
	uint64_t interrupt_bitmap[(256 + 63) / 64];
};

struct kvm_msr_entry {
	uint32_t index;
	uint32_t reserved;
	uint64_t data;
};

struct kvm_msrs {
	uint32_t nmsrs;
	uint32_t pad;
	struct kvm_msr_entry entries[0];
};

struct kvm_cpuid_entry2 {
	uint32_t function;
	uint32_t index;
	uint32_t flags;
	uint32_t eax;
	uint32_t ebx;
	uint32_t ecx;
	uint32_t edx;
	uint32_t padding[3];
};

struct kvm_cpuid2 {
	uint32_t nent;
	uint32_t padding;
	struct kvm_cpuid_entry2 entries[0];
};

struct kvm_fpu {
	uint8_t fpr[8][16];
	uint16_t fcw;
	uint16_t fsw;
	uint8_t ftwx;
	uint8_t pad0;
	uint16_t last_opcode;
	uint64_t last_ip;
	uint64_t last_dp;
	uint8_t xmm[16][16];
	uint32_t mxcsr;
	uint32_t pad2;
};

struct kvm_lapic_state {
	uint8_t regs[1024];
};

struct kvm_vcpu_events {
	struct {
		uint8_t injected;
		uint8_t nr;
		uint8_t has_error_code;
		uint8_t pending;
		uint32_t error_code;
	} exception;
	struct {
		uint8_t injected;
		uint8_t nr;
		uint8_t soft;
		uint8_t shadow;
	} interrupt;
	struct {
		uint8_t injected;
		uint8_t pending;
		uint8_t masked;
		uint8_t pad;
	} nmi;
	uint32_t sipi_vector;
	uint32_t flags;
	struct {
		uint8_t smm;
		uint8_t pending;
		uint8_t smm_inside_nmi;
		uint8_t latched_init;
	} smi;
	struct {
		uint8_t pending;
	} triple_fault;
	uint8_t reserved[26];
	uint8_t exception_has_payload;
	uint64_t exception_payload;
};

struct kvm_pit_channel_state {
	uint32_t count;
	uint16_t latched_count;
	uint8_t count_latched;
	uint8_t status_latched;
	uint8_t status;
	uint8_t read_state;
	uint8_t write_state;
	uint8_t write_latch;
	uint8_t rw_mode;
	uint8_t mode;
	uint8_t bcd;
	uint8_t gate;
	int64_t count_load_time;
};

struct kvm_pit_state2 {
	struct kvm_pit_channel_state channels[3];
	uint32_t flags;
	uint32_t reserved[9];
};

struct kvm_irqchip {
	uint32_t chip_id;
	uint32_t pad;
	union {
		uint8_t dummy[512];
	} chip;
};

struct kvm_irq_routing_irqchip {
	uint32_t irqchip;
	uint32_t pin;
};

struct kvm_irq_routing_msi {
	uint32_t address_lo;
	uint32_t address_hi;
	uint32_t data;
	union {
		uint32_t pad;
		uint32_t devid;
	};
};

struct kvm_irq_routing_s390_adapter {
	uint64_t ind_addr;
	uint64_t summary_addr;
	uint64_t ind_offset;
	uint32_t summary_offset;
	uint32_t adapter_id;
};

struct kvm_irq_routing_hv_sint {
	uint32_t vcpu;
	uint32_t sint;
};

struct kvm_irq_routing_xen_evtchn {
	uint32_t port;
	uint32_t vcpu;
	uint32_t priority;
};

struct kvm_irq_routing_entry {
	uint32_t gsi;
	uint32_t type;
	uint32_t flags;
	uint32_t pad;
	union {
		struct kvm_irq_routing_irqchip irqchip;
		struct kvm_irq_routing_msi msi;
		struct kvm_irq_routing_s390_adapter adapter;
		struct kvm_irq_routing_hv_sint hv_sint;
		struct kvm_irq_routing_xen_evtchn xen_evtchn;
		uint32_t pad[8];
	} u;
};

struct kvm_irq_routing {
	uint32_t nr;
	uint32_t flags;
	uint8_t entries[0]; /* nr * struct kvm_irq_routing_entry (48 bytes), raw */
};

struct kvm_userspace_memory_region {
	uint32_t slot;
	uint32_t flags;
	uint64_t guest_phys_addr;
	uint64_t memory_size;
	uint64_t userspace_addr;
};

struct kvm_translation {
	uint64_t linear_address;
	uint64_t physical_address;
	uint8_t valid;
	uint8_t writeable;
	uint8_t usermode;
	uint8_t pad[5];
};

struct kvm_irq_level {
	union {
		uint32_t irq;
		int32_t status;
	};
	uint32_t level;
};

struct kvm_clock_data {
	uint64_t clock;
	uint32_t flags;
	uint32_t pad0;
	uint64_t realtime;
	uint64_t host_tsc;
	uint32_t pad[4];
};

struct kvm_vmx_nested_state_data {
	uint8_t vmcs12[KVM_STATE_NESTED_VMX_VMCS_SIZE];
	uint8_t shadow_vmcs12[KVM_STATE_NESTED_VMX_VMCS_SIZE];
};

struct kvm_svm_nested_state_data {
	uint8_t vmcb12[0x1000]; /* unused on Intel host, kept for size math */
};

struct kvm_vmx_nested_state_hdr {
	uint64_t vmxon_pa;
	uint64_t vmcs12_pa;
	struct {
		uint16_t flags;
	} smm;
	uint16_t pad;
	uint32_t flags;
	uint64_t preemption_timer_deadline;
};

struct kvm_svm_nested_state_hdr {
	uint64_t vmcb_pa;
};

struct kvm_nested_state {
	uint16_t flags;
	uint16_t format;
	uint32_t size;
	union {
		struct kvm_vmx_nested_state_hdr vmx;
		struct kvm_svm_nested_state_hdr svm;
		uint8_t pad[120];
	} hdr;
	union {
		struct kvm_vmx_nested_state_data vmx[0];
		struct kvm_svm_nested_state_data svm[0];
	} data;
};

/* kvm_run layout, minimal: we only need kvm_run.exit_reason reads. */
struct kvm_run {
	uint8_t padding[0]; /* mmap'd, page-sized; we read exit_reason at offset 0 */
};

/* ------------------------------------------------------------------ */
/* PRNG (xorshift64*, per-child seed)                                   */
/* ------------------------------------------------------------------ */

static uint64_t rng_state;

static inline uint64_t rnd64(void)
{
	uint64_t x = rng_state;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng_state = x;
	return x;
}

static inline uint32_t rnd32(void)
{
	return (uint32_t)(rnd64() >> 32);
}

static inline uint64_t rndn(uint64_t n)
{
	return n ? rnd64() % n : 0;
}

static void fill_rand(void *buf, size_t len)
{
	uint8_t *p = buf;
	size_t i;
	for (i = 0; i + 8 <= len; i += 8) {
		uint64_t v = rnd64();
		memcpy(p + i, &v, 8);
	}
	for (; i < len; i++)
		p[i] = (uint8_t)rnd64();
}

/* Bias helpers: 25% of the time produce "structured" values. */
static inline uint32_t biased_msr_index(void)
{
	static const uint32_t hot[] = {
		0x00000000, 0x00000010, 0x0000001b, 0x00000020, 0x000000c0,
		0x000000e7, 0x00000174, 0x0000017b, 0x000001a0, 0x00000277,
		0x00000480, 0x00000481, 0x00000482, 0x00000483, 0x00000484,
		0x00000485, 0x00000486, 0x00000488, 0x00000489, 0x0000048b,
		0x0000048c, 0x0000048d, 0x0000048e, 0x00000490, 0x00000491,
		0x00000492, 0x00000493, 0x000004c0, 0x000004c1, 0x000004c2,
		0x000004c3, 0x000004c4, 0x000004c5, 0x000004c6, 0x000004cd,
		0x000004d0, 0x000004d1, 0x00000500, 0x0000056f, 0x00000570,
		0x00000571, 0x00000572, 0x000005a0, 0x000005a1, 0x000005a2,
		0x00000600, 0x00000601, 0x00000602, 0x00000606, 0x0000060a,
		0x00000611, 0x00000613, 0x00000616, 0x00000617, 0x00000619,
		0x0000061a, 0x0000061b, 0x0000061c, 0x0000061d, 0x0000061e,
		0x0000061f, 0x00000620, 0x00000621, 0x00000622, 0x00000623,
		0x00000624, 0x00000625, 0x00000626, 0x00000627, 0x00000628,
		0x00000629, 0x0000062a, 0x0000062b, 0x0000062c, 0x0000062d,
		0x0000062e, 0x0000062f, 0x00000630, 0x00000631, 0x00000632,
		0x00000633, 0x00000634, 0x00000635, 0x00000636, 0x00000637,
		0x00000638, 0x00000639, 0x0000063a, 0x0000063b, 0x0000063e,
		0x0000063f, 0x00000640, 0x00000641, 0x00000660, 0x00000661,
		0x00000680, 0x00000681, 0x00000682, 0x00000683, 0x00000684,
		0x00000685, 0x00000686, 0x00000687, 0x00000688, 0x00000689,
		0x0000068a, 0x0000068b, 0x0000068c, 0x0000068d, 0x0000068e,
		0x0000068f, 0x00000690, 0x00000691, 0x00000692, 0x00000693,
		0x00000694, 0x00000695, 0x00000696, 0x00000697, 0x00000698,
		0x00000699, 0x0000069a, 0x0000069b, 0x0000069c, 0x0000069d,
		0x0000069e, 0x0000069f, 0x000006a0, 0x000006c0, 0x000006c1,
		0x000006c2, 0x000006c3, 0x000006c4, 0x000006c5, 0x000006c6,
		0x000006c7, 0x000006c8, 0x000006c9, 0x000006ca, 0x000006cb,
		0x000006cc, 0x000006cd, 0x000006ce, 0x000006cf, 0x000006d0,
		0x000006d1, 0x000006d2, 0x000006d3, 0x000006d4, 0x000006d5,
		0x000006d6, 0x000006d7, 0x000006d8, 0x000006d9, 0x000006da,
		0x000006db, 0x000006dc, 0x000006dd, 0x000006de, 0x000006df,
		0x000006e0, 0x000006e1, 0x000006e2, 0x000006e3, 0x000006e4,
		0x000006e5, 0x000006e6, 0x000006e7, 0x000006e8, 0x000006e9,
		0x000006ea, 0x000006eb, 0x000006ec, 0x000006ed, 0x000006ee,
		0x000006ef, 0x000006f0, 0x000006f1, 0x000006f2, 0x000006f3,
		0x000006f4, 0x000006f5, 0x000006f6, 0x000006f7, 0x000006f8,
		0x000006f9, 0x000006fa, 0x000006fb, 0x000006fc, 0x000006fd,
		0x000006fe, 0x000006ff, 0x00000800, 0x00000802, 0x00000803,
		0x00000808, 0x00000809, 0x0000080b, 0x0000080f, 0x00000820,
		0x00000828, 0x0000082a, 0x0000082b, 0x0000082f, 0x00000830,
		0x00000831, 0x00000832, 0x00000833, 0x00000834, 0x00000835,
		0x00000836, 0x00000837, 0x00000838, 0x00000839, 0x0000083a,
		0x0000083b, 0x0000083c, 0x0000083d, 0x0000083e, 0x0000083f,
		0x00000840, 0x00000841, 0x00000848, 0x00000849, 0x0000084a,
		0x0000084b, 0x0000084c, 0x0000084d, 0x0000084e, 0x0000084f,
		0x00000850, 0x00000851, 0x00000852, 0x00000853, 0x00000854,
		0x00000855, 0x00000856, 0x00000857, 0x00000858, 0x00000859,
		0x0000085a, 0x0000085b, 0x0000085c, 0x0000085d, 0x0000085e,
		0x0000085f, 0x000008ef, 0x00000903, 0x00000904, 0x00000905,
		0x00000906, 0x00000907, 0x00000908, 0x0000090a, 0x0000090b,
		0x0000090c, 0x0000090d, 0x0000090e, 0x00000910, 0x00000911,
		0x00000912, 0x00000913, 0x00000914, 0x00000915, 0x00000916,
		0x00000917, 0x00000918, 0x00000919, 0x0000091a, 0x0000091b,
		0x0000091c, 0x0000091d, 0x0000091e, 0x0000091f, 0x00000920,
		0x00000921, 0x00000922, 0x00000923, 0x00000924, 0x00000925,
		0x00000926, 0x00000927, 0x00000928, 0x00000929, 0x0000092a,
		0x0000092b, 0x0000092c, 0x0000092d, 0x0000092e, 0x0000092f,
		0x00000930, 0x00000931, 0x00000932, 0x00000933, 0x00000934,
		0x00000935, 0x00000936, 0x00000937, 0x00000938, 0x00000939,
		0x0000093a, 0x0000093b, 0x0000093c, 0x0000093d, 0x0000093e,
		0x0000093f, 0x00000940, 0x00000941, 0x00000942, 0x00000943,
		0x00000944, 0x00000945, 0x00000946, 0x00000947, 0x00000948,
		0x00000949, 0x0000094a, 0x0000094b, 0x0000094c, 0x0000094d,
		0x0000094e, 0x0000094f, 0x00000950, 0x00000951, 0x00000952,
		0x00000953, 0x00000954, 0x00000955, 0x00000956, 0x00000957,
		0x00000958, 0x00000959, 0x0000095a, 0x0000095b, 0x0000095c,
		0x0000095d, 0x0000095e, 0x0000095f, 0x00000960, 0x00000961,
		0x00000962, 0x00000963, 0x00000964, 0x00000965, 0x00000966,
		0x00000967, 0x00000968, 0x00000969, 0x0000096a, 0x0000096b,
		0x0000096c, 0x0000096d, 0x0000096e, 0x0000096f, 0x00000970,
		0x00000971, 0x00000972, 0x00000973, 0x00000974, 0x00000975,
		0x00000976, 0x00000977, 0x00000978, 0x00000979, 0x0000097a,
		0x0000097b, 0x0000097c, 0x0000097d, 0x0000097e, 0x0000097f,
		0x00000980, 0x00000981, 0x00000982, 0x00000983, 0x00000984,
		0x00000985, 0x00000986, 0x00000987, 0x00000988, 0x00000989,
		0x0000098a, 0x0000098b, 0x0000098c, 0x0000098d, 0x0000098e,
		0x0000098f, 0x00000990, 0x00000991, 0x00000992, 0x00000993,
		0x00000994, 0x00000995, 0x00000996, 0x00000997, 0x00000998,
		0x00000999, 0x0000099a, 0x0000099b, 0x0000099c, 0x0000099d,
		0x0000099e, 0x0000099f, 0x000009a0, 0x000009a1, 0x000009a2,
		0x000009a3, 0x000009a4, 0x000009a5, 0x000009a6, 0x000009a7,
		0x000009a8, 0x000009a9, 0x000009aa, 0x000009ab, 0x000009ac,
		0x000009ad, 0x000009ae, 0x000009af, 0x000009b0, 0x000009b1,
		0x000009b2, 0x000009b3, 0x000009b4, 0x000009b5, 0x000009b6,
		0x000009b7, 0x000009b8, 0x000009b9, 0x000009ba, 0x000009bb,
		0x000009bc, 0x000009bd, 0x000009be, 0x000009bf, 0x00000a0f,
		0x00000a10, 0x00000a11, 0x00000a12, 0x00000a13, 0x00000c80,
		0x00000c81, 0x00000c82, 0x00000c83, 0x00000c84, 0x00000c85,
		0x00000c86, 0x00000c87, 0x00000c88, 0x00000c89, 0x00000c8a,
		0x00000c8b, 0x00000c8c, 0x00000c8d, 0x00000c8e, 0x00000c8f,
		0x00000c90, 0x00000c91, 0x00000c92, 0x00000c93, 0x00000c94,
		0x00000c95, 0x00000c96, 0x00000c97, 0x00000c98, 0x00000c99,
		0x00000c9a, 0x00000c9b, 0x00000c9c, 0x00000c9d, 0x00000c9e,
		0x00000c9f, 0x00000ca0, 0x00000ca1, 0x00000ca2, 0x00000ca3,
		0x00000ca4, 0x00000ca5, 0x00000ca6, 0x00000ca7, 0x00000ca8,
		0x00000ca9, 0x00000caa, 0x00000cab, 0x00000cac, 0x00000cad,
		0x00000cae, 0x00000caf, 0x00000cb0, 0x00000cb1, 0x00000cb2,
		0x00000cb3, 0x00000cb4, 0x00000cb5, 0x00000cb6, 0x00000cb7,
		0x00000cb8, 0x00000cb9, 0x00000cba, 0x00000cbb, 0x00000cbc,
		0x00000cbd, 0x00000cbe, 0x00000cbf, 0x00000d00, 0x00000d01,
		0x00000d02, 0x00000d03, 0x00000d04, 0x00000d05, 0x00000d06,
		0x00000d07, 0x00000d08, 0x00000d09, 0x00000d0a, 0x00000d0b,
		0x00000d0c, 0x00000d0d, 0x00000d0e, 0x00000d0f, 0x00000d10,
		0x00000d11, 0x00000d12, 0x00000d13, 0x00000d14, 0x00000d15,
		0x00000d16, 0x00000d17, 0x00000d18, 0x00000d19, 0x00000d1a,
		0x00000d1b, 0x00000d1c, 0x00000d1d, 0x00000d1e, 0x00000d1f,
		0x00000d20, 0x00000d21, 0x00000d22, 0x00000d23, 0x00000d24,
		0x00000d25, 0x00000d26, 0x00000d27, 0x00000d28, 0x00000d29,
		0x00000d2a, 0x00000d2b, 0x00000d2c, 0x00000d2d, 0x00000d2e,
		0x00000d2f, 0x00000d30, 0x00000d31, 0x00000d32, 0x00000d33,
		0x00000d34, 0x00000d35, 0x00000d36, 0x00000d37, 0x00000d38,
		0x00000d39, 0x00000d3a, 0x00000d3b, 0x00000d3c, 0x00000d3d,
		0x00000d3e, 0x00000d3f, 0x00000da0, 0x00000da1, 0x00000da2,
		0x00000da3, 0x00000da4, 0x00000da5, 0x00000da6, 0x00000da7,
		0x00000da8, 0x00000da9, 0x00000daa, 0x00000dab, 0x00000dac,
		0x00000dad, 0x00000dae, 0x00000daf, 0x00000db0, 0x00000db1,
		0x00000db2, 0x00000db3, 0x00000db4, 0x00000db5, 0x00000db6,
		0x00000db7, 0x00000db8, 0x00000db9, 0x00000dba, 0x00000dbb,
		0x00000dbc, 0x00000dbd, 0x00000dbe, 0x00000dbf, 0x00000dc0,
		0x00000dc1, 0x00000dc2, 0x00000dc3, 0x00000dc4, 0x00000dc5,
		0x00000dc6, 0x00000dc7, 0x00000dc8, 0x00000dc9, 0x00000dca,
		0x00000dcb, 0x00000dcc, 0x00000dcd, 0x00000dce, 0x00000dcf,
		0x00000dd0, 0x00000dd1, 0x00000dd2, 0x00000dd3, 0x00000dd4,
		0x00000dd5, 0x00000dd6, 0x00000dd7, 0x00000dd8, 0x00000dd9,
		0x00000dda, 0x00000ddb, 0x00000ddc, 0x00000ddd, 0x00000dde,
		0x00000ddf, 0x00000de0, 0x00000de1, 0x00000de2, 0x00000de3,
		0x00000de4, 0x00000de5, 0x00000de6, 0x00000de7, 0x00000de8,
		0x00000de9, 0x00000dea, 0x00000deb, 0x00000dec, 0x00000ded,
		0x00000dee, 0x00000def, 0x00000df0, 0x00000df1, 0x00000df2,
		0x00000df3, 0x00000df4, 0x00000df5, 0x00000df6, 0x00000df7,
		0x00000df8, 0x00000df9, 0x00000dfa, 0x00000dfb, 0x00000dfc,
		0x00000dfd, 0x00000dfe, 0x00000dff, 0x00001000, 0x00001001,
		0x00001002, 0x00001003, 0x00001004, 0x00001005, 0x00001006,
		0x00001007, 0x00001008, 0x00001009, 0x0000100a, 0x0000100b,
		0x0000100c, 0x0000100d, 0x0000100e, 0x0000100f, 0x00001700,
		0x00001b01, 0x00001b02, 0x00001b03, 0x00001b04, 0x00001c80,
		0x00001c81, 0x00001c82, 0x00001c84, 0x00001c90, 0x00001c91,
		0x00001c9c, 0x00001c9d, 0x00001d03, 0x00001d90, 0x00001d91,
		0x00001d92, 0x00001d93, 0x00001da0, 0x00001da1, 0x00001da2,
		0x00001da3, 0x00001da4, 0x00001da5, 0x00001da6, 0x00001da7,
		0x00001da8, 0x00001da9, 0x00001daa, 0x00001dab, 0x00001dac,
		0x00001dad, 0x00001dae, 0x00001daf, 0x00001db0, 0x00001db1,
		0x00001db2, 0x00001db3, 0x00001db4, 0x00001db5, 0x00001db6,
		0x00001db7, 0x00001db8, 0x00001db9, 0x00001dba, 0x00001dbb,
		0x00001dbc, 0x00001dbd, 0x00001dbe, 0x00001dbf, 0x00002ea6,
		0x00004000, 0x00004001, 0x00004002, 0x00004003, 0x00004004,
		0x00004005, 0x00004006, 0x00004007, 0x00004008, 0x00004009,
		0x0000400a, 0x0000400b, 0x0000400c, 0x0000400d, 0x0000400e,
		0x0000400f, 0x00004010, 0x00004011, 0x00004012, 0x00004013,
		0x00004014, 0x00004015, 0x00004016, 0x00004017, 0x00004018,
		0x00004019, 0x0000401a, 0x0000401b, 0x0000401c, 0x0000401d,
		0x0000401e, 0x0000401f, 0x00004020, 0x00004021, 0x00004022,
		0x00004023, 0x00004024, 0x00004025, 0x00004026, 0x00004027,
		0x00004028, 0x00004029, 0x0000402a, 0x0000402b, 0x0000402c,
		0x0000402d, 0x0000402e, 0x0000402f, 0x00004030, 0x00004031,
		0x00004032, 0x00004033, 0x00004034, 0x00004035, 0x00004036,
		0x00004037, 0x00004038, 0x00004039, 0x0000403a, 0x0000403b,
		0x0000403c, 0x0000403d, 0x0000403e, 0x0000403f, 0x00004040,
		0x00004041, 0x00004042, 0x00004043, 0x00004044, 0x00004045,
		0x00004046, 0x00004047, 0x00004048, 0x00004049, 0x0000404a,
		0x0000404b, 0x0000404c, 0x0000404d, 0x0000404e, 0x0000404f,
		0x00004050, 0x00004051, 0x00004052, 0x00004053, 0x00004054,
		0x00004055, 0x00004056, 0x00004057, 0x00004058, 0x00004059,
		0x0000405a, 0x0000405b, 0x0000405c, 0x0000405d, 0x0000405e,
		0x0000405f, 0x00004060, 0x00004061, 0x00004062, 0x00004063,
		0x00004064, 0x00004065, 0x00004066, 0x00004067, 0x00004068,
		0x00004069, 0x0000406a, 0x0000406b, 0x0000406c, 0x0000406d,
		0x0000406e, 0x0000406f, 0x00004070, 0x00004071, 0x00004072,
		0x00004073, 0x00004074, 0x00004075, 0x00004076, 0x00004077,
		0x00004078, 0x00004079, 0x0000407a, 0x0000407b, 0x0000407c,
		0x0000407d, 0x0000407e, 0x0000407f, 0x00004080, 0x00004081,
		0x00004082, 0x00004083, 0x00004084, 0x00004085, 0x00004086,
		0x00004087, 0x00004088, 0x00004089, 0x0000408a, 0x0000408b,
		0x0000408c, 0x0000408d, 0x0000408e, 0x0000408f, 0x00004090,
		0x00004091, 0x00004092, 0x00004093, 0x00004094, 0x00004095,
		0x00004096, 0x00004097, 0x00004098, 0x00004099, 0x0000409a,
		0x0000409b, 0x0000409c, 0x0000409d, 0x0000409e, 0x0000409f,
		0x000040a0, 0x000040a1, 0x000040a2, 0x000040a3, 0x000040a4,
		0x000040a5, 0x000040a6, 0x000040a7, 0x000040a8, 0x000040a9,
		0x000040aa, 0x000040ab, 0x000040ac, 0x000040ad, 0x000040ae,
		0x000040af, 0x000040b0, 0x000040b1, 0x000040b2, 0x000040b3,
		0x000040b4, 0x000040b5, 0x000040b6, 0x000040b7, 0x000040b8,
		0x000040b9, 0x000040ba, 0x000040bb, 0x000040bc, 0x000040bd,
		0x000040be, 0x000040bf, 0x000040c0, 0x000040c1, 0x000040c2,
		0x000040c3, 0x000040c4, 0x000040c5, 0x000040c6, 0x000040c7,
		0x000040c8, 0x000040c9, 0x000040ca, 0x000040cb, 0x000040cc,
		0x000040cd, 0x000040ce, 0x000040cf, 0x000040d0, 0x000040d1,
		0x000040d2, 0x000040d3, 0x000040d4, 0x000040d5, 0x000040d6,
		0x000040d7, 0x000040d8, 0x000040d9, 0x000040da, 0x000040db,
		0x000040dc, 0x000040dd, 0x000040de, 0x000040df, 0x000040e0,
		0x000040e1, 0x000040e2, 0x000040e3, 0x000040e4, 0x000040e5,
		0x000040e6, 0x000040e7, 0x000040e8, 0x000040e9, 0x000040ea,
		0x000040eb, 0x000040ec, 0x000040ed, 0x000040ee, 0x000040ef,
		0x000040f0, 0x000040f1, 0x000040f2, 0x000040f3, 0x000040f4,
		0x000040f5, 0x000040f6, 0x000040f7, 0x000040f8, 0x000040f9,
		0x000040fa, 0x000040fb, 0x000040fc, 0x000040fd, 0x000040fe,
		0x000040ff, 0x00004b564d00, 0x00004b564d01, 0x00004b564d02,
		0x00004b564d03, 0x00004b564d04, 0x00004b564d05, 0x00004b564d06,
		0x00004b564d07, 0x00004b564d08, 0x00004b564d09, 0x00004b564d0a,
		0x00004b564d0b, 0x00004b564d0c, 0x00004b564d0d, 0x00004b564d0e,
		0x00004b564d0f, 0x00004b564d10, 0x00004b564d11, 0x00004b564d12,
		0x00004b564d13, 0x00004b564d14, 0x00004b564d15, 0x00004b564d16,
		0x00004b564d17, 0x00004b564d18, 0x00004b564d19, 0x00004b564d1a,
		0x00004b564d1b, 0x00004b564d1c, 0x00004b564d1d, 0x00004b564d1e,
		0x00004b564d1f, 0x00004b564d20, 0x00004b564d21, 0x00004b564d22,
		0x00004b564d23, 0x00004b564d24, 0x00004b564d25, 0x00004b564d26,
		0xc0000080, 0xc0000081, 0xc0000082, 0xc0000083, 0xc0000084,
		0xc0000085, 0xc0000086, 0xc0000087, 0xc0000088, 0xc0000089,
		0xc000008a, 0xc000008b, 0xc000008c, 0xc000008d, 0xc000008e,
		0xc000008f, 0xc0000100, 0xc0000101, 0xc0000102, 0xc0000103,
		0xc0000104, 0xc0000105, 0xc0000106, 0xc0000107, 0xc0000108,
		0xc0000109, 0xc000010a, 0xc000010b, 0xc000010c, 0xc000010d,
		0xc000010e, 0xc000010f, 0xc0000110, 0xc0000111, 0xc0000112,
		0xc0000113, 0xc0000114, 0xc0000115, 0xc0000116, 0xc0000117,
		0xc0000118, 0xc0000119, 0xc000011a, 0xc000011b, 0xc000011c,
		0xc000011d, 0xc000011e, 0xc000011f, 0xc0000120, 0xc0000121,
		0xc0000122, 0xc0000123, 0xc0000124, 0xc0000125, 0xc0000126,
		0xc0000127, 0xc0000128, 0xc0000129, 0xc000012a, 0xc000012b,
		0xc000012c, 0xc000012d, 0xc000012e, 0xc000012f, 0xc0000130,
		0xc0000131, 0xc0000132, 0xc0000133, 0xc0000134, 0xc0000135,
		0xc0000136, 0xc0000137, 0xc0000138, 0xc0000139, 0xc000013a,
		0xc000013b, 0xc000013c, 0xc000013d, 0xc000013e, 0xc000013f,
		0xc0000140, 0xc0000141, 0xc0000142, 0xc0000143, 0xc0000144,
		0xc0000145, 0xc0000146, 0xc0000147, 0xc0000148, 0xc0000149,
		0xc000014a, 0xc000014b, 0xc000014c, 0xc000014d, 0xc000014e,
		0xc000014f, 0xc0000150, 0xc0000151, 0xc0000152, 0xc0000153,
		0xc0000154, 0xc0000155, 0xc0000156, 0xc0000157, 0xc0000158,
		0xc0000159, 0xc000015a, 0xc000015b, 0xc000015c, 0xc000015d,
		0xc000015e, 0xc000015f, 0xc0000160, 0xc0000161, 0xc0000162,
		0xc0000163, 0xc0000164, 0xc0000165, 0xc0000166, 0xc0000167,
		0xc0000168, 0xc0000169, 0xc000016a, 0xc000016b, 0xc000016c,
		0xc000016d, 0xc000016e, 0xc000016f, 0xc0000170, 0xc0000171,
		0xc0000172, 0xc0000173, 0xc0000174, 0xc0000175, 0xc0000176,
		0xc0000177, 0xc0000178, 0xc0000179, 0xc000017a, 0xc000017b,
		0xc000017c, 0xc000017d, 0xc000017e, 0xc000017f, 0xc0000180,
		0xc0000181, 0xc0000182, 0xc0000183, 0xc0000184, 0xc0000185,
		0xc0000186, 0xc0000187, 0xc0000188, 0xc0000189, 0xc000018a,
		0xc000018b, 0xc000018c, 0xc000018d, 0xc000018e, 0xc000018f,
		0xc0000190, 0xc0000191, 0xc0000192, 0xc0000193, 0xc0000194,
		0xc0000195, 0xc0000196, 0xc0000197, 0xc0000198, 0xc0000199,
		0xc000019a, 0xc000019b, 0xc000019c, 0xc000019d, 0xc000019e,
		0xc000019f, 0xc00001a0, 0xc00001a1, 0xc00001a2, 0xc00001a3,
		0xc00001a4, 0xc00001a5, 0xc00001a6, 0xc00001a7, 0xc00001a8,
		0xc00001a9, 0xc00001aa, 0xc00001ab, 0xc00001ac, 0xc00001ad,
		0xc00001ae, 0xc00001af, 0xc00001b0, 0xc00001b1, 0xc00001b2,
		0xc00001b3, 0xc00001b4, 0xc00001b5, 0xc00001b6, 0xc00001b7,
		0xc00001b8, 0xc00001b9, 0xc00001ba, 0xc00001bb, 0xc00001bc,
		0xc00001bd, 0xc00001be, 0xc00001bf, 0xc00001c0, 0xc00001c1,
		0xc00001c2, 0xc00001c3, 0xc00001c4, 0xc00001c5, 0xc00001c6,
		0xc00001c7, 0xc00001c8, 0xc00001c9, 0xc00001ca, 0xc00001cb,
		0xc00001cc, 0xc00001cd, 0xc00001ce, 0xc00001cf, 0xc00001d0,
		0xc00001d1, 0xc00001d2, 0xc00001d3, 0xc00001d4, 0xc00001d5,
		0xc00001d6, 0xc00001d7, 0xc00001d8, 0xc00001d9, 0xc00001da,
		0xc00001db, 0xc00001dc, 0xc00001dd, 0xc00001de, 0xc00001df,
		0xc00001e0, 0xc00001e1, 0xc00001e2, 0xc00001e3, 0xc00001e4,
		0xc00001e5, 0xc00001e6, 0xc00001e7, 0xc00001e8, 0xc00001e9,
		0xc00001ea, 0xc00001eb, 0xc00001ec, 0xc00001ed, 0xc00001ee,
		0xc00001ef, 0xc00001f0, 0xc00001f1, 0xc00001f2, 0xc00001f3,
		0xc00001f4, 0xc00001f5, 0xc00001f6, 0xc00001f7, 0xc00001f8,
		0xc00001f9, 0xc00001fa, 0xc00001fb, 0xc00001fc, 0xc00001fd,
		0xc00001fe, 0xc00001ff, 0xc0000200, 0xc0000201, 0xc0000202,
		0xc0000203, 0xc0000204, 0xc0000205, 0xc0000206, 0xc0000207,
		0xc0000208, 0xc0000209, 0xc000020a, 0xc000020b, 0xc000020c,
		0xc000020d, 0xc000020e, 0xc000020f, 0xc0000210, 0xc0000211,
		0xc0000212, 0xc0000213, 0xc0000214, 0xc0000215, 0xc0000216,
		0xc0000217, 0xc0000218, 0xc0000219, 0xc000021a, 0xc000021b,
		0xc000021c, 0xc000021d, 0xc000021e, 0xc000021f, 0xc0000220,
		0xc0000221, 0xc0000222, 0xc0000223, 0xc0000224, 0xc0000225,
		0xc0000226, 0xc0000227, 0xc0000228, 0xc0000229, 0xc000022a,
		0xc000022b, 0xc000022c, 0xc000022d, 0xc000022e, 0xc000022f,
		0xc0000230, 0xc0000231, 0xc0000232, 0xc0000233, 0xc0000234,
		0xc0000235, 0xc0000236, 0xc0000237, 0xc0000238, 0xc0000239,
		0xc000023a, 0xc000023b, 0xc000023c, 0xc000023d, 0xc000023e,
		0xc000023f, 0xc0000240, 0xc0000241, 0xc0000242, 0xc0000243,
		0xc0000244, 0xc0000245, 0xc0000246, 0xc0000247, 0xc0000248,
		0xc0000249, 0xc000024a, 0xc000024b, 0xc000024c, 0xc000024d,
		0xc000024e, 0xc000024f, 0xc0000250, 0xc0000251, 0xc0000252,
		0xc0000253, 0xc0000254, 0xc0000255, 0xc0000256, 0xc0000257,
		0xc0000258, 0xc0000259, 0xc000025a, 0xc000025b, 0xc000025c,
		0xc000025d, 0xc000025e, 0xc000025f, 0xc0000260, 0xc0000261,
		0xc0000262, 0xc0000263, 0xc0000264, 0xc0000265, 0xc0000266,
		0xc0000267, 0xc0000268, 0xc0000269, 0xc000026a, 0xc000026b,
		0xc000026c, 0xc000026d, 0xc000026e, 0xc000026f, 0xc0000270,
		0xc0000271, 0xc0000272, 0xc0000273, 0xc0000274, 0xc0000275,
		0xc0000276, 0xc0000277, 0xc0000278, 0xc0000279, 0xc000027a,
		0xc000027b, 0xc000027c, 0xc000027d, 0xc000027e, 0xc000027f,
		0xc0000280, 0xc0000281, 0xc0000282, 0xc0000283, 0xc0000284,
		0xc0000285, 0xc0000286, 0xc0000287, 0xc0000288, 0xc0000289,
		0xc000028a, 0xc000028b, 0xc000028c, 0xc000028d, 0xc000028e,
		0xc000028f, 0xc0000290, 0xc0000291, 0xc0000292, 0xc0000293,
		0xc0000294, 0xc0000295, 0xc0000296, 0xc0000297, 0xc0000298,
		0xc0000299, 0xc000029a, 0xc000029b, 0xc000029c, 0xc000029d,
		0xc000029e, 0xc000029f, 0xc00002a0, 0xc00002a1, 0xc00002a2,
		0xc00002a3, 0xc00002a4, 0xc00002a5, 0xc00002a6, 0xc00002a7,
		0xc00002a8, 0xc00002a9, 0xc00002aa, 0xc00002ab, 0xc00002ac,
		0xc00002ad, 0xc00002ae, 0xc00002af, 0xc00002b0, 0xc00002b1,
		0xc00002b2, 0xc00002b3, 0xc00002b4, 0xc00002b5, 0xc00002b6,
		0xc00002b7, 0xc00002b8, 0xc00002b9, 0xc00002ba, 0xc00002bb,
		0xc00002bc, 0xc00002bd, 0xc00002be, 0xc00002bf, 0xc00002c0,
		0xc00002c1, 0xc00002c2, 0xc00002c3, 0xc00002c4, 0xc00002c5,
		0xc00002c6, 0xc00002c7, 0xc00002c8, 0xc00002c9, 0xc00002ca,
		0xc00002cb, 0xc00002cc, 0xc00002cd, 0xc00002ce, 0xc00002cf,
		0xc00002d0, 0xc00002d1, 0xc00002d2, 0xc00002d3, 0xc00002d4,
		0xc00002d5, 0xc00002d6, 0xc00002d7, 0xc00002d8, 0xc00002d9,
		0xc00002da, 0xc00002db, 0xc00002dc, 0xc00002dd, 0xc00002de,
		0xc00002df, 0xc00002e0, 0xc00002e1, 0xc00002e2, 0xc00002e3,
		0xc00002e4, 0xc00002e5, 0xc00002e6, 0xc00002e7, 0xc00002e8,
		0xc00002e9, 0xc00002ea, 0xc00002eb, 0xc00002ec, 0xc00002ed,
		0xc00002ee, 0xc00002ef, 0xc00002f0, 0xc00002f1, 0xc00002f2,
		0xc00002f3, 0xc00002f4, 0xc00002f5, 0xc00002f6, 0xc00002f7,
		0xc00002f8, 0xc00002f9, 0xc00002fa, 0xc00002fb, 0xc00002fc,
		0xc00002fd, 0xc00002fe, 0xc00002ff, 0xc0010000, 0xc0010001,
		0xc0010002, 0xc0010003, 0xc0010004, 0xc0010005, 0xc0010006,
		0xc0010007, 0xc0010008, 0xc0010009, 0xc001000a, 0xc001000b,
		0xc001000c, 0xc001000d, 0xc001000e, 0xc001000f, 0xc0010010,
		0xc0010011, 0xc0010012, 0xc0010013, 0xc0010014, 0xc0010015,
		0xc0010016, 0xc0010017, 0xc0010018, 0xc0010019, 0xc001001a,
		0xc001001b, 0xc001001c, 0xc001001d, 0xc001001e, 0xc001001f,
		0xc0010020, 0xc0010021, 0xc0010022, 0xc0010023, 0xc0010024,
		0xc0010025, 0xc0010026, 0xc0010027, 0xc0010028, 0xc0010029,
		0xc001002a, 0xc001002b, 0xc001002c, 0xc001002d, 0xc001002e,
		0xc001002f, 0xc0010030, 0xc0010031, 0xc0010032, 0xc0010033,
		0xc0010034, 0xc0010035, 0xc0010036, 0xc0010037, 0xc0010038,
		0xc0010039, 0xc001003a, 0xc001003b, 0xc001003c, 0xc001003d,
		0xc001003e, 0xc001003f, 0xc0010040, 0xc0010041, 0xc0010042,
		0xc0010043, 0xc0010044, 0xc0010045, 0xc0010046, 0xc0010047,
		0xc0010048, 0xc0010049, 0xc001004a, 0xc001004b, 0xc001004c,
		0xc001004d, 0xc001004e, 0xc001004f, 0xc0010114, 0xc0010115,
		0xc0010116, 0xc0010117, 0xc0010118, 0xc0010119, 0xc001011a,
		0xc001011b, 0xc001011c, 0xc001011d, 0xc001011e, 0xc001011f,
		0xc0010120, 0xc0010121, 0xc0010122, 0xc0010123, 0xc0010124,
		0xc0010125, 0xc0010126, 0xc0010127, 0xc0010128, 0xc0010129,
		0xc001012a, 0xc001012b, 0xc001012c, 0xc001012d, 0xc001012e,
		0xc001012f, 0xc0010130, 0xc0010131, 0xc0010132, 0xc0010133,
		0xc0010134, 0xc0010135, 0xc0010136, 0xc0010137, 0xc0010138,
		0xc0010139, 0xc001013a, 0xc001013b, 0xc001013c, 0xc001013d,
		0xc001013e, 0xc001013f, 0xc0010140, 0xc0010141, 0xc0010142,
		0xc0010143, 0xc0010144, 0xc0010145, 0xc0010146, 0xc0010147,
		0xc0010148, 0xc0010149, 0xc001014a, 0xc001014b, 0xc001014c,
		0xc001014d, 0xc001014e, 0xc001014f, 0xc0010150, 0xc0010151,
		0xc0010152, 0xc0010153, 0xc0010154, 0xc0010155, 0xc0010156,
		0xc0010157, 0xc0010158, 0xc0010159, 0xc001015a, 0xc001015b,
		0xc001015c, 0xc001015d, 0xc001015e, 0xc001015f, 0xc0011020,
		0xc0011021, 0xc0011022, 0xc0011023, 0xc0011024, 0xc0011025,
		0xc0011026, 0xc0011027, 0xc0011028, 0xc0011029, 0xc001102a,
		0xc001102b, 0xc001102c, 0xc001102d, 0xc001102e, 0xc001102f,
		0xc0011030, 0xc0011031, 0xc0011032, 0xc0011033, 0xc0011034,
		0xc0011035, 0xc0011036, 0xc0011037, 0xc0011038, 0xc0011039,
		0xc001103a, 0xc001103b, 0xc001103c, 0xc001103d, 0xc001103e,
		0xc001103f, 0xc0011040, 0xc0011041, 0xc0011042, 0xc0011043,
		0xc0011044, 0xc0011045, 0xc0011046, 0xc0011047, 0xc0011048,
		0xc0011049, 0xc001104a, 0xc001104b, 0xc001104c, 0xc001104d,
		0xc001104e, 0xc001104f, 0xc0011050, 0xc0011051, 0xc0011052,
		0xc0011053, 0xc0011054, 0xc0011055, 0xc0011056, 0xc0011057,
		0xc0011058, 0xc0011059, 0xc001105a, 0xc001105b, 0xc001105c,
		0xc001105d, 0xc001105e, 0xc001105f, 0xc0012000, 0xc0012001,
		0xc0012002, 0xc0012003, 0xc0012004, 0xc0012005, 0xc0012006,
		0xc0012007, 0xc0012008, 0xc0012009, 0xc001200a, 0xc001200b,
		0xc001200c, 0xc001200d, 0xc001200e, 0xc001200f, 0xc0012010,
		0xc0012011, 0xc0012012, 0xc0012013, 0xc0012014, 0xc0012015,
		0xc0012016, 0xc0012017, 0xc0012018, 0xc0012019, 0xc001201a,
		0xc001201b, 0xc001201c, 0xc001201d, 0xc001201e, 0xc001201f,
		0xc0012020, 0xc0012021, 0xc0012022, 0xc0012023, 0xc0012024,
		0xc0012025, 0xc0012026, 0xc0012027, 0xc0012028, 0xc0012029,
		0xc001202a, 0xc001202b, 0xc001202c, 0xc001202d, 0xc001202e,
		0xc001202f, 0xc0012030, 0xc0012031, 0xc0012032, 0xc0012033,
		0xc0012034, 0xc0012035, 0xc0012036, 0xc0012037, 0xc0012038,
		0xc0012039, 0xc001203a, 0xc001203b, 0xc001203c, 0xc001203d,
		0xc001203e, 0xc001203f, 0xc0012040, 0xc0012041, 0xc0012042,
		0xc0012043, 0xc0012044, 0xc0012045, 0xc0012046, 0xc0012047,
		0xc0012048, 0xc0012049, 0xc001204a, 0xc001204b, 0xc001204c,
		0xc001204d, 0xc001204e, 0xc001204f, 0xc0012050, 0xc0012051,
		0xc0012052, 0xc0012053, 0xc0012054, 0xc0012055, 0xc0012056,
		0xc0012057, 0xc0012058, 0xc0012059, 0xc001205a, 0xc001205b,
		0xc001205c, 0xc001205d, 0xc001205e, 0xc001205f, 0xc0012060,
		0xc0012061, 0xc0012062, 0xc0012063, 0xc0012064, 0xc0012065,
		0xc0012066, 0xc0012067, 0xc0012068, 0xc0012069, 0xc001206a,
		0xc001206b, 0xc001206c, 0xc001206d, 0xc001206e, 0xc001206f,
		0xc0012070, 0xc0012071, 0xc0012072, 0xc0012073, 0xc0012074,
		0xc0012075, 0xc0012076, 0xc0012077, 0xc0012078, 0xc0012079,
		0xc001207a, 0xc001207b, 0xc001207c, 0xc001207d, 0xc001207e,
		0xc001207f, 0xc0012080, 0xc0012081, 0xc0012082, 0xc0012083,
		0xc0012084, 0xc0012085, 0xc0012086, 0xc0012087, 0xc0012088,
		0xc0012089, 0xc001208a, 0xc001208b, 0xc001208c, 0xc001208d,
		0xc001208e, 0xc001208f, 0xc0012090, 0xc0012091, 0xc0012092,
		0xc0012093, 0xc0012094, 0xc0012095, 0xc0012096, 0xc0012097,
		0xc0012098, 0xc0012099, 0xc001209a, 0xc001209b, 0xc001209c,
		0xc001209d, 0xc001209e, 0xc001209f, 0xc00120a0, 0xc00120a1,
		0xc00120a2, 0xc00120a3, 0xc00120a4, 0xc00120a5, 0xc00120a6,
		0xc00120a7, 0xc00120a8, 0xc00120a9, 0xc00120aa, 0xc00120ab,
		0xc00120ac, 0xc00120ad, 0xc00120ae, 0xc00120af, 0xc00120b0,
		0xc00120b1, 0xc00120b2, 0xc00120b3, 0xc00120b4, 0xc00120b5,
		0xc00120b6, 0xc00120b7, 0xc00120b8, 0xc00120b9, 0xc00120ba,
		0xc00120bb, 0xc00120bc, 0xc00120bd, 0xc00120be, 0xc00120bf,
		0xc00120c0, 0xc00120c1, 0xc00120c2, 0xc00120c3, 0xc00120c4,
		0xc00120c5, 0xc00120c6, 0xc00120c7, 0xc00120c8, 0xc00120c9,
		0xc00120ca, 0xc00120cb, 0xc00120cc, 0xc00120cd, 0xc00120ce,
		0xc00120cf, 0xc00120d0, 0xc00120d1, 0xc00120d2, 0xc00120d3,
		0xc00120d4, 0xc00120d5, 0xc00120d6, 0xc00120d7, 0xc00120d8,
		0xc00120d9, 0xc00120da, 0xc00120db, 0xc00120dc, 0xc00120dd,
		0xc00120de, 0xc00120df, 0xc00120e0, 0xc00120e1, 0xc00120e2,
		0xc00120e3, 0xc00120e4, 0xc00120e5, 0xc00120e6, 0xc00120e7,
		0xc00120e8, 0xc00120e9, 0xc00120ea, 0xc00120eb, 0xc00120ec,
		0xc00120ed, 0xc00120ee, 0xc00120ef, 0xc00120f0, 0xc00120f1,
		0xc00120f2, 0xc00120f3, 0xc00120f4, 0xc00120f5, 0xc00120f6,
		0xc00120f7, 0xc00120f8, 0xc00120f9, 0xc00120fa, 0xc00120fb,
		0xc00120fc, 0xc00120fd, 0xc00120fe, 0xc00120ff, 0xffffffff,
	};
	if (rndn(4) == 0)
		return hot[rndn(sizeof(hot) / sizeof(hot[0]))];
	return rnd32();
}

static inline uint64_t biased_gpa(uint64_t mem_size)
{
	/* 50%: inside our memslot (page-aligned), else arbitrary. */
	if (rndn(2) == 0)
		return (rnd64() % (mem_size - 0x1000)) & ~0xfffULL;
	return rnd64() & ~0xfULL;
}

/* ------------------------------------------------------------------ */
/* Per-op fuzz bodies                                                   */
/* ------------------------------------------------------------------ */

#define MSR_BUF_MAX 4096
#define CPUID_NMAX  128
#define ROUTING_NMAX 64

static uint64_t g_mem_size = 64UL * 1024 * 1024;

static void op_set_msrs(int vcpu_fd)
{
	/* Byte-built buffer: header + nmsrs * (u32 index, u32 reserved, u64 data). */
	static uint8_t buf[8 + MSR_BUF_MAX * 16];
	uint32_t nmsrs;
	size_t i;
	uint32_t *hdr = (uint32_t *)buf;

	if (rndn(4) == 0)
		nmsrs = 1 + (uint32_t)rndn(MSR_BUF_MAX);   /* force alloc paths */
	else
		nmsrs = 1 + (uint32_t)rndn(32);
	if (nmsrs > MSR_BUF_MAX)
		nmsrs = MSR_BUF_MAX;
	hdr[0] = nmsrs;
	hdr[1] = (uint32_t)rnd64();                    /* pad field, random   */
	for (i = 0; i < nmsrs; i++) {
		uint8_t *e = buf + 8 + i * 16;
		uint32_t idx;
		uint64_t data;
		if (rndn(2) == 0)
			idx = biased_msr_index();
		else
			memcpy(&idx, (uint8_t[]){ (uint8_t)rnd64(), (uint8_t)rnd64(),
						  (uint8_t)rnd64(), (uint8_t)rnd64() }, 4);
		data = rnd64();
		if (rndn(8) == 0)
			data = 0;                          /* zero writes         */
		memcpy(e, &idx, 4);
		memset(e + 4, 0, 4);                       /* reserved = 0 mostly */
		if (rndn(16) == 0)
			memset(e + 4, 0xff, 4);             /* garbage reserved     */
		memcpy(e + 8, &data, 8);
	}
	(void)ioctl(vcpu_fd, KVM_SET_MSRS, buf);
}

static void op_set_cpuid2(int vcpu_fd)
{
	static struct kvm_cpuid2 *hdr;
	static uint8_t *buf;
	uint32_t nent, i;

	if (!buf) {
		buf = calloc(1, 8 + CPUID_NMAX * sizeof(struct kvm_cpuid_entry2));
		if (!buf)
			exit(ENOMEM);
	}
	nent = 1 + (uint32_t)rndn(CPUID_NMAX);
	if (rndn(64) == 0)
		nent = 0;
	hdr = (struct kvm_cpuid2 *)buf;
	hdr->nent = nent;
	hdr->padding = (uint32_t)rnd64();
	for (i = 0; i < nent; i++) {
		struct kvm_cpuid_entry2 *en =
			(void *)buf + 8 + i * sizeof(*en);
		en->function = rndn(4) == 0 ? ((const uint32_t[]){ 0x00000000, 0x00000001,
				0x0000000d, 0x0000000f, 0x40000000, 0x4fffffff,
				0x80000000, 0x80000001, 0x80000008,
				0xc0000000 })[rndn(10)] : rnd32();
		en->index = rndn(4) == 0 ? (uint32_t)rndn(64) : rnd32();
		en->flags = rnd32();
		en->eax = rnd32();
		en->ebx = rnd32();
		en->ecx = rnd32();
		en->edx = rnd32();
	}
	(void)ioctl(vcpu_fd, KVM_SET_CPUID2, buf);
}

static void op_set_sregs(int vcpu_fd)
{
	struct kvm_sregs sr;

	fill_rand(&sr, sizeof(sr));
	if (rndn(2) == 0) {
		/* structured-ish canonical state */
		memset(&sr, 0, sizeof(sr));
		sr.cs.base = 0;
		sr.cs.limit = 0xffffffff;
		sr.cs.selector = 0x08;
		sr.cs.type = 11;
		sr.cs.present = 1;
		sr.cs.s = 1;
		sr.cs.l = 1;
		sr.cs.g = 1;
		sr.cr0 = 0x80010011;
		sr.cr4 = rndn(2) ? 0x20 : 0x26f0;
		sr.efer = 0x500;
		sr.apic_base = 0xfee00000;
	}
	(void)ioctl(vcpu_fd, KVM_SET_SREGS, &sr);
}

static void op_set_regs(int vcpu_fd)
{
	struct kvm_regs r;

	fill_rand(&r, sizeof(r));
	if (rndn(3) == 0) {
		r.rip = rndn(2) == 0 ? 0 : biased_gpa(g_mem_size);
		r.rflags = 0x202;
	}
	(void)ioctl(vcpu_fd, KVM_SET_REGS, &r);
}

static void op_set_fpu(int vcpu_fd)
{
	struct kvm_fpu f;

	fill_rand(&f, sizeof(f));
	if (rndn(4) == 0)
		f.fcw = 0x37f;
	(void)ioctl(vcpu_fd, KVM_SET_FPU, &f);
}

static void op_set_lapic(int vcpu_fd)
{
	struct kvm_lapic_state la;

	fill_rand(&la, sizeof(la));
	(void)ioctl(vcpu_fd, KVM_SET_LAPIC, &la);
}

static void op_set_vcpu_events(int vcpu_fd)
{
	struct kvm_vcpu_events ev;

	fill_rand(&ev, sizeof(ev));
	if (rndn(4) == 0)
		memset(&ev, 0, sizeof(ev));
	(void)ioctl(vcpu_fd, KVM_SET_VCPU_EVENTS, &ev);
}

static void op_set_nested_state(int vcpu_fd)
{
	/* kvm_nested_state header + optional vmcs12/shadow data region.
	 *
	 * v1.1 FIX: the buffer must cover the full default-case datasz range
	 * (rndn(0x2100) -> 0..0x20FF). The v1.0 buffer was 0x2000+64 bytes,
	 * so any datasz above 0x2040 made fill_rand write past the end of the
	 * calloc'd buffer into glibc heap metadata -> late SIGABRT (seeds
	 * 1006/1009/1024/1025 aborted this way; fuzzer bug, NOT a kernel
	 * finding). Capacity is now 0x2100+64, in bounds for every datasz.
	 */
	static uint8_t *buf;
	size_t datasz;
	struct kvm_nested_state *ns;

	if (!buf) {
		buf = calloc(1, sizeof(struct kvm_nested_state) + 0x2100 + 64);
		if (!buf)
			exit(ENOMEM);
	}
	memset(buf, 0, sizeof(struct kvm_nested_state) + 0x2100 + 64);
	ns = (struct kvm_nested_state *)buf;

	switch (rndn(4)) {
	case 0:  datasz = 0; break;
	case 1:  datasz = KVM_STATE_NESTED_VMX_VMCS_SIZE; break;
	case 2:  datasz = 2 * KVM_STATE_NESTED_VMX_VMCS_SIZE; break;
	default: datasz = (size_t)rndn(0x2100); break;
	}
	ns->format = KVM_STATE_NESTED_FORMAT_VMX;
	ns->flags = rndn(2) == 0 ? 0 : (uint16_t)rnd64();
	ns->size = (uint32_t)(sizeof(struct kvm_nested_state) + datasz);
	if (rndn(16) == 0)
		ns->size = rnd32();                       /* inconsistent size */

	/* header: bias toward acceptance so vmcs12 copy path is reached */
	ns->hdr.vmx.vmxon_pa = rndn(4) == 0 ? 0xffffffffffffffffULL
					    : biased_gpa(g_mem_size);
	ns->hdr.vmx.vmcs12_pa = rndn(4) == 0 ? 0xffffffffffffffffULL
					     : biased_gpa(g_mem_size);
	ns->hdr.vmx.smm.flags = (uint16_t)rnd64();
	ns->hdr.vmx.pad = (uint16_t)rnd64();
	ns->hdr.vmx.flags = rnd32();
	ns->hdr.vmx.preemption_timer_deadline = rnd64();

	/* the payload: ARBITRARY VMCS12 bytes -> nested.c parse surface */
	fill_rand(buf + sizeof(struct kvm_nested_state), datasz);
	(void)ioctl(vcpu_fd, KVM_SET_NESTED_STATE, buf);
}

static void op_set_irqchip(int vm_fd)
{
	struct kvm_irqchip ic;

	fill_rand(&ic, sizeof(ic));
	if (rndn(2) == 0)
		ic.chip_id = (uint32_t)rndn(4);           /* 0..3: pic/pit?/ioapic */
	else
		ic.chip_id = rnd32();
	(void)ioctl(vm_fd, KVM_SET_IRQCHIP, &ic);
}

static void op_set_pit2(int vm_fd)
{
	struct kvm_pit_state2 pit;

	fill_rand(&pit, sizeof(pit));
	if (rndn(4) == 0)
		pit.flags = 0;
	(void)ioctl(vm_fd, KVM_SET_PIT2, &pit);
}

static void op_set_gsi_routing(int vm_fd)
{
	static uint8_t *buf;
	uint32_t nr, i;
	const size_t esz = sizeof(struct kvm_irq_routing_entry);

	if (!buf) {
		buf = calloc(1, 8 + ROUTING_NMAX * esz);
		if (!buf)
			exit(ENOMEM);
	}
	memset(buf, 0, 8 + ROUTING_NMAX * esz);
	nr = 1 + (uint32_t)rndn(ROUTING_NMAX);
	((uint32_t *)buf)[0] = nr;
	((uint32_t *)buf)[1] = rndn(16) == 0 ? rnd32() : 0;  /* flags */
	for (i = 0; i < nr; i++) {
		uint8_t *e = buf + 8 + i * esz;
		uint32_t gsi = (uint32_t)rndn(32);
		uint32_t type = (uint32_t)rndn(8);        /* 0..7 incl. MSI, S390... */
		memcpy(e, &gsi, 4);
		memcpy(e + 4, &type, 4);
		fill_rand(e + 8, esz - 8);                /* flags/pad + union */
	}
	(void)ioctl(vm_fd, KVM_SET_GSI_ROUTING, buf);
}

static void op_irq_line(int vm_fd)
{
	struct kvm_irq_level il;

	fill_rand(&il, sizeof(il));
	if (rndn(2) == 0)
		il.irq = (uint32_t)rndn(32);
	(void)ioctl(vm_fd, KVM_IRQ_LINE, &il);
}

static void op_set_clock(int vm_fd)
{
	struct kvm_clock_data cd;

	fill_rand(&cd, sizeof(cd));
	if (rndn(4) == 0)
		cd.flags = 0;
	(void)ioctl(vm_fd, KVM_SET_CLOCK, &cd);
}

static void op_translate(int vcpu_fd)
{
	struct kvm_translation tr;

	tr.linear_address = rnd64();
	(void)ioctl(vcpu_fd, KVM_TRANSLATE, &tr);
}

static void op_set_tsc_khz(int vcpu_fd)
{
	uint64_t khz = rnd64();

	(void)ioctl(vcpu_fd, KVM_SET_TSC_KHZ, (void *)(uintptr_t)khz);
}

static volatile sig_atomic_t run_interrupted;
static volatile sig_atomic_t g_diag_vm, g_diag_iter, g_diag_op;

/*
 * v1.1 diagnostics: any child abort/segv self-identifies (vm, iteration,
 * op bucket) so a future anomaly is attributable in one read of the log.
 * The bucket ranges map 1:1 to the op classes in the dispatch chain below.
 */
static void on_fatal(int sig)
{
	char msg[160];
	int n = snprintf(msg, sizeof(msg),
			 "[vm%d] FATAL sig=%d at iter=%lld opbucket=%d\n",
			 (int)g_diag_vm, sig, (long long)g_diag_iter,
			 (int)g_diag_op);
	(void)write(STDERR_FILENO, msg, n);
	_exit(128 + sig);
}

static void on_alarm(int sig)
{
	(void)sig;
	run_interrupted = 1;
}

static void op_run(int vcpu_fd)
{
	int ret;

	/* 2s watchdog: a garbage-state L2 may spin in guest mode. */
	run_interrupted = 0;
	alarm(2);
	ret = ioctl(vcpu_fd, KVM_RUN, NULL);
	alarm(0);
	if (ret == 0) {
		/* drain the exit: just re-run until exit or interrupt */
		for (int i = 0; i < 4 && !run_interrupted; i++) {
			alarm(1);
			if (ioctl(vcpu_fd, KVM_RUN, NULL) != 0)
				break;
			alarm(0);
		}
		alarm(0);
	}
}

/* ------------------------------------------------------------------ */
/* Child: one VM, one vcpu, fuzz loop                                  */
/* ------------------------------------------------------------------ */

#ifdef KVMFUZZ_SIZE_CHECK
__attribute__((unused))
#endif
static int child_main(int vm_idx, uint64_t iters, uint64_t seed)
{
	int kvm_fd, vm_fd, vcpu_fd;
	void *ram;
	struct kvm_userspace_memory_region region;

	rng_state = seed ? seed : 0x9e3779b97f4a7c15ULL ^ (uint64_t)getpid();
	kvm_fd = open("/dev/kvm", O_RDWR);
	if (kvm_fd < 0) {
		fprintf(stderr, "[vm%d] open /dev/kvm: %s\n", vm_idx,
			strerror(errno));
		return 1;
	}
	vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, 0);
	if (vm_fd < 0) {
		fprintf(stderr, "[vm%d] KVM_CREATE_VM: %s\n", vm_idx,
			strerror(errno));
		return 1;
	}
	ram = mmap(NULL, g_mem_size, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (ram == MAP_FAILED) {
		fprintf(stderr, "[vm%d] mmap ram: %s\n", vm_idx, strerror(errno));
		return 1;
	}
	memset(&region, 0, sizeof(region));
	region.slot = 0;
	region.flags = rndn(8) ? 0 : (KVM_MEM_LOG_DIRTY_PAGES | KVM_MEM_READONLY);
	region.guest_phys_addr = 0;
	region.memory_size = g_mem_size;
	region.userspace_addr = (uintptr_t)ram;
	if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
		fprintf(stderr, "[vm%d] SET_USER_MEMORY_REGION: %s\n", vm_idx,
			strerror(errno));

	(void)ioctl(vm_fd, KVM_CREATE_IRQCHIP, 0);

	vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
	if (vcpu_fd < 0) {
		fprintf(stderr, "[vm%d] KVM_CREATE_VCPU: %s\n", vm_idx,
			strerror(errno));
		return 1;
	}
	(void)mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED,
		   vcpu_fd, 0);

	signal(SIGALRM, on_alarm);
	signal(SIGABRT, on_fatal);
	signal(SIGSEGV, on_fatal);
	signal(SIGBUS, on_fatal);
	g_diag_vm = vm_idx;

	for (uint64_t it = 0; it < iters; it++) {
		uint64_t op = rnd64();
		/* v1.1: compute the dispatch bucket once; also latched into
		 * g_diag_op so on_fatal() can report the op bucket at the
		 * moment of a child abort. Behavior and the RNG stream are
		 * unchanged: bucket == op % 1024, computed identically. */
		uint64_t bucket = op % 1024;
		g_diag_iter = (sig_atomic_t)it;
		g_diag_op = (sig_atomic_t)bucket;

		/* weights (out of 1024): MSRS 380, NESTED 160, CPUID2 100,
		 * SREGS 80, REGS 60, VCPU_EVENTS 50, FPU 30, LAPIC 30,
		 * RUN 20, then VM-level ops ~110 total. */
		if (bucket < 380)
			op_set_msrs(vcpu_fd);
		else if (bucket < 540)
			op_set_nested_state(vcpu_fd);
		else if (bucket < 640)
			op_set_cpuid2(vcpu_fd);
		else if (bucket < 720)
			op_set_sregs(vcpu_fd);
		else if (bucket < 780)
			op_set_regs(vcpu_fd);
		else if (bucket < 830)
			op_set_vcpu_events(vcpu_fd);
		else if (bucket < 860)
			op_set_fpu(vcpu_fd);
		else if (bucket < 890)
			op_set_lapic(vcpu_fd);
		else if (bucket < 910)
			op_run(vcpu_fd);
		else if (bucket < 940)
			op_set_irqchip(vm_fd);
		else if (bucket < 960)
			op_set_gsi_routing(vm_fd);
		else if (bucket < 980)
			op_irq_line(vm_fd);
		else if (bucket < 990)
			op_set_pit2(vm_fd);
		else if (bucket < 1000)
			op_set_clock(vm_fd);
		else if (bucket < 1010)
			op_translate(vcpu_fd);
		else
			op_set_tsc_khz(vcpu_fd);

		if ((it % 20000) == 19999)
			printf("[vm%d] iter %llu/%llu\n", vm_idx,
			       (unsigned long long)(it + 1),
			       (unsigned long long)iters);
		fflush(stdout);
	}
	printf("[vm%d] DONE\n", vm_idx);
	return 0;
}

#ifndef KVMFUZZ_SIZE_CHECK
int main(int argc, char **argv)
{
	int n_vms = argc > 1 ? atoi(argv[1]) : 5;
	long long iters = argc > 2 ? atoll(argv[2]) : 200000LL;
	uint64_t seed = argc > 3 ? strtoull(argv[3], NULL, 0) : 0;
	pid_t *pids;
	int i, alive;

	if (n_vms < 1)
		n_vms = 1;
	if (n_vms > 16)
		n_vms = 16;
	if (!seed)
		seed = (uint64_t)time(NULL) ^ 0x1234ULL;
	printf("kvmfuzz start: vms=%d iters=%lld seed=%llu\n", n_vms, iters,
	       (unsigned long long)seed);
	fflush(stdout);

	pids = calloc(n_vms, sizeof(pid_t));
	if (!pids)
		return 1;
	for (i = 0; i < n_vms; i++) {
		pids[i] = fork();
		if (pids[i] == 0)
			_exit(child_main(i, (uint64_t)iters,
					 seed + 0x1000000ULL * (uint64_t)i));
	}
	alive = n_vms;
	while (alive > 0) {
		int status;
		pid_t p = wait(&status);
		if (p < 0)
			break;
		for (i = 0; i < n_vms; i++) {
			if (pids[i] == p) {
				printf("[parent] vm%d exited status=%#x\n",
				       i, status);
				fflush(stdout);
				alive--;
				break;
			}
		}
	}
	printf("kvmfuzz complete\n");
	return 0;
}
#else /* KVMFUZZ_SIZE_CHECK: ABI verification harness.
 * Compiled with -DKVMFUZZ_SIZE_CHECK, prints sizeof/ioctl numbers for
 * every embedded struct. The repo workflow diffs this against a
 * reference binary built from the verbatim 6.18.y UAPI headers. */
int main(void)
{
#define P(s) printf("sizeof %-32s %zu\n", #s, sizeof(struct s))
	P(kvm_regs);           P(kvm_segment);        P(kvm_dtable);
	P(kvm_sregs);          P(kvm_msr_entry);     P(kvm_msrs);
	P(kvm_cpuid_entry2);   P(kvm_cpuid2);         P(kvm_fpu);
	P(kvm_lapic_state);    P(kvm_vcpu_events);    P(kvm_pit_channel_state);
	P(kvm_pit_state2);     P(kvm_irqchip);        P(kvm_irq_routing_entry);
	P(kvm_irq_routing);    P(kvm_userspace_memory_region);
	P(kvm_translation);    P(kvm_irq_level);      P(kvm_clock_data);
	P(kvm_nested_state);   P(kvm_vmx_nested_state_data);
	P(kvm_vmx_nested_state_hdr); P(kvm_svm_nested_state_data);
#undef P
#define I(c) printf("ioctl %-32s %#lx\n", #c, (unsigned long)c)
	I(KVM_GET_API_VERSION); I(KVM_CREATE_VM);      I(KVM_CREATE_VCPU);
	I(KVM_SET_USER_MEMORY_REGION); I(KVM_RUN);      I(KVM_SET_REGS);
	I(KVM_SET_SREGS);       I(KVM_TRANSLATE);      I(KVM_SET_MSRS);
	I(KVM_SET_FPU);         I(KVM_SET_LAPIC);      I(KVM_SET_CPUID2);
	I(KVM_SET_VCPU_EVENTS); I(KVM_SET_PIT2);       I(KVM_CREATE_IRQCHIP);
	I(KVM_IRQ_LINE);        I(KVM_SET_IRQCHIP);    I(KVM_SET_GSI_ROUTING);
	I(KVM_SET_CLOCK);       I(KVM_SET_TSC_KHZ);    I(KVM_GET_NESTED_STATE);
	I(KVM_SET_NESTED_STATE);
#undef I
	printf("check complete\n");
	return 0;
}
#endif
