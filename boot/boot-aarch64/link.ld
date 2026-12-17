/* QEMU virt ELF boot, after the FDT at the start of RAM. */
ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
  ro PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
  user_text PT_LOAD FLAGS(5);
  user_stack PT_LOAD FLAGS(6);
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
  __user_text_start = .;
  .user_text : { KEEP(*(.user.text)) } :user_text
  __user_code_end = .;
  . = ALIGN(4096);
  __user_text_end = .;
  . += 4096; /* deliberately unmapped stack guard */
  __user_stack_bottom = .;
  .user_stack (NOLOAD) : { . += 4096; } :user_stack
  __user_stack_top = .;
  __image_end = .;
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.GNU-stack) }
}
ASSERT(__image_end <= 0x40200000, "bootstrap image must fit the first 2 MiB RAM window")
ASSERT(__user_text_end - __user_text_start == 4096, "bootstrap EL0 program must fit one page")
