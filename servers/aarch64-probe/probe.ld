ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
  ro PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x401e0000;
  .text : { KEEP(*(.text.entry)) *(.text .text.*) } :text
  .rodata ALIGN(4096) : { *(.rodata .rodata.*) } :ro
  .data ALIGN(4096) : { *(.data .data.* .got .got.*) } :data
  .bss (NOLOAD) : { *(.bss .bss.* COMMON) } :data
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.GNU-stack) }
}
