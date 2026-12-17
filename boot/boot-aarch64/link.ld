/* QEMU virt ELF boot, after the FDT at the start of RAM. */
ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
  ro PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x40100000;
  __text_start = .;
  .text ALIGN(4096) : {
    KEEP(*(.text.entry))
    KEEP(*(.text.vectors))
    *(.text .text.*)
  } :text
  . = ALIGN(4096);
  __ro_start = .;
  .rodata : { *(.rodata .rodata.*) } :ro
  . = ALIGN(4096);
  __rw_start = .;
  .data : { *(.data .data.* .got .got.*) } :data
  .bss (NOLOAD) : ALIGN(16) {
    __bss_start = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(16);
    __bss_end = .;
    __stack_bottom = .;
    . += 32768;
    __stack_top = .;
  } :data
  . = ALIGN(4096);
  __image_end = .;
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.GNU-stack) }
}
ASSERT(__image_end <= 0x401e0000, "bootstrap kernel must not overlap the native app window")
