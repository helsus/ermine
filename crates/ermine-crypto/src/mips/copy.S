# Bulk copy for MIPS32r2 little-endian (o32 ABI).
#
# void ermine_copy(u8 *dst /*a0*/, const u8 *src /*a1*/, size_t len /*a2*/)
#
# dst and src do not overlap.
        .set    push
        .set    mips32r2
        .set    noreorder
        .set    noat
        .set    nomacro
        .section .text.ermine_copy,"ax",@progbits
        .align  2
        .globl  ermine_copy
        .type   ermine_copy,@function
ermine_copy:
        sltiu   $t0, $a2, 8
        bnez    $t0, 6f
        negu    $t0, $a0
        andi    $t0, $t0, 3
        beqz    $t0, 2f
        subu    $a2, $a2, $t0
1:      lbu     $t1, 0($a1)
        addiu   $t0, $t0, -1
        addiu   $a1, $a1, 1
        sb      $t1, 0($a0)
        bnez    $t0, 1b
        addiu   $a0, $a0, 1
2:      srl     $t9, $a2, 6
        andi    $t0, $a1, 3
        beqz    $t9, 5f
        andi    $a2, $a2, 63
        bnez    $t0, 4f
        nop
3:
        lw      $t0, 0($a1)
        lw      $t1, 4($a1)
        lw      $t2, 8($a1)
        lw      $t3, 12($a1)
        lw      $t4, 16($a1)
        lw      $t5, 20($a1)
        lw      $t6, 24($a1)
        lw      $t7, 28($a1)
        sw      $t0, 0($a0)
        sw      $t1, 4($a0)
        sw      $t2, 8($a0)
        sw      $t3, 12($a0)
        sw      $t4, 16($a0)
        sw      $t5, 20($a0)
        sw      $t6, 24($a0)
        sw      $t7, 28($a0)
        lw      $t0, 32($a1)
        lw      $t1, 36($a1)
        lw      $t2, 40($a1)
        lw      $t3, 44($a1)
        lw      $t4, 48($a1)
        lw      $t5, 52($a1)
        lw      $t6, 56($a1)
        lw      $t7, 60($a1)
        sw      $t0, 32($a0)
        sw      $t1, 36($a0)
        sw      $t2, 40($a0)
        sw      $t3, 44($a0)
        sw      $t4, 48($a0)
        sw      $t5, 52($a0)
        sw      $t6, 56($a0)
        sw      $t7, 60($a0)
        addiu   $t9, $t9, -1
        addiu   $a1, $a1, 64
        bnez    $t9, 3b
        addiu   $a0, $a0, 64
        b       5f
        nop
4:
        lwr     $t0, 0($a1)
        lwl     $t0, 3($a1)
        lwr     $t1, 4($a1)
        lwl     $t1, 7($a1)
        lwr     $t2, 8($a1)
        lwl     $t2, 11($a1)
        lwr     $t3, 12($a1)
        lwl     $t3, 15($a1)
        lwr     $t4, 16($a1)
        lwl     $t4, 19($a1)
        lwr     $t5, 20($a1)
        lwl     $t5, 23($a1)
        lwr     $t6, 24($a1)
        lwl     $t6, 27($a1)
        lwr     $t7, 28($a1)
        lwl     $t7, 31($a1)
        sw      $t0, 0($a0)
        sw      $t1, 4($a0)
        sw      $t2, 8($a0)
        sw      $t3, 12($a0)
        sw      $t4, 16($a0)
        sw      $t5, 20($a0)
        sw      $t6, 24($a0)
        sw      $t7, 28($a0)
        lwr     $t0, 32($a1)
        lwl     $t0, 35($a1)
        lwr     $t1, 36($a1)
        lwl     $t1, 39($a1)
        lwr     $t2, 40($a1)
        lwl     $t2, 43($a1)
        lwr     $t3, 44($a1)
        lwl     $t3, 47($a1)
        lwr     $t4, 48($a1)
        lwl     $t4, 51($a1)
        lwr     $t5, 52($a1)
        lwl     $t5, 55($a1)
        lwr     $t6, 56($a1)
        lwl     $t6, 59($a1)
        lwr     $t7, 60($a1)
        lwl     $t7, 63($a1)
        sw      $t0, 32($a0)
        sw      $t1, 36($a0)
        sw      $t2, 40($a0)
        sw      $t3, 44($a0)
        sw      $t4, 48($a0)
        sw      $t5, 52($a0)
        sw      $t6, 56($a0)
        sw      $t7, 60($a0)
        addiu   $t9, $t9, -1
        addiu   $a1, $a1, 64
        bnez    $t9, 4b
        addiu   $a0, $a0, 64
5:      srl     $t9, $a2, 2
        beqz    $t9, 6f
        andi    $a2, $a2, 3
55:     lwr     $t0, 0($a1)
        lwl     $t0, 3($a1)
        addiu   $t9, $t9, -1
        addiu   $a1, $a1, 4
        sw      $t0, 0($a0)
        bnez    $t9, 55b
        addiu   $a0, $a0, 4
6:      beqz    $a2, 8f
        nop
7:      lbu     $t0, 0($a1)
        addiu   $a2, $a2, -1
        addiu   $a1, $a1, 1
        sb      $t0, 0($a0)
        bnez    $a2, 7b
        addiu   $a0, $a0, 1
8:      jr      $ra
        nop
        .size   ermine_copy, .-ermine_copy
        .set    pop
