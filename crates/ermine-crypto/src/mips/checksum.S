# Native-endian Internet checksum of aligned u32 words, summed with maddu in HI/LO: no overflow
# below 2^32 words.
# The 1004K has no hardware prefetcher; pref never faults, so it may run past the end.
#
# uint32_t ermine_sum_words(const uint32_t *src, size_t words)
# uint32_t ermine_copy_sum_words(uint32_t *dst, const uint32_t *src, size_t words)
# Return a folded, uncomplemented native-endian sum. No overread; dst and src
# do not overlap.
.set push
.set mips32r2
.set noreorder
.set noat
.text

# Folds HI:LO to 16 bits in v0.
.macro FOLD
    mfhi $t0
    mflo $v0
    addu $v0, $v0, $t0
    sltu $t0, $v0, $t0
    addu $v0, $v0, $t0
    srl $t0, $v0, 16
    andi $v0, $v0, 65535
    addu $v0, $v0, $t0
    srl $t0, $v0, 16
    andi $v0, $v0, 65535
    jr $ra
    addu $v0, $v0, $t0
.endm

.align 2
.globl ermine_sum_words
.type ermine_sum_words,@function
ermine_sum_words:
    mtlo $zero
    mthi $zero
    li $t9, 1
    pref 0, 32($a0)
    pref 0, 64($a0)
    srl $a2, $a1, 3
    beqz $a2, 3f
    andi $a1, $a1, 7
1:
    pref 0, 96($a0)
    lw $t0, 0($a0)
    lw $t1, 4($a0)
    lw $t2, 8($a0)
    lw $t3, 12($a0)
    lw $t4, 16($a0)
    lw $t5, 20($a0)
    lw $t6, 24($a0)
    lw $t7, 28($a0)
    maddu $t0, $t9
    maddu $t1, $t9
    maddu $t2, $t9
    maddu $t3, $t9
    maddu $t4, $t9
    maddu $t5, $t9
    addiu $a2, $a2, -1
    maddu $t6, $t9
    addiu $a0, $a0, 32
    bnez $a2, 1b
    maddu $t7, $t9
3:
    beqz $a1, 5f
    nop
4:
    lw $t0, 0($a0)
    addiu $a1, $a1, -1
    addiu $a0, $a0, 4
    bnez $a1, 4b
    maddu $t0, $t9
5:
    FOLD
.size ermine_sum_words, .-ermine_sum_words

.align 2
.globl ermine_copy_sum_words
.type ermine_copy_sum_words,@function
ermine_copy_sum_words:
    mtlo $zero
    mthi $zero
    li $t9, 1
    pref 0, 32($a1)
    pref 0, 64($a1)
    srl $t8, $a2, 3
    beqz $t8, 3f
    andi $a2, $a2, 7
1:
    pref 0, 96($a1)
    pref 1, 96($a0)
    lw $t0, 0($a1)
    lw $t1, 4($a1)
    lw $t2, 8($a1)
    lw $t3, 12($a1)
    lw $t4, 16($a1)
    lw $t5, 20($a1)
    lw $t6, 24($a1)
    lw $t7, 28($a1)
    sw $t0, 0($a0)
    maddu $t0, $t9
    sw $t1, 4($a0)
    maddu $t1, $t9
    sw $t2, 8($a0)
    maddu $t2, $t9
    sw $t3, 12($a0)
    maddu $t3, $t9
    sw $t4, 16($a0)
    maddu $t4, $t9
    sw $t5, 20($a0)
    maddu $t5, $t9
    sw $t6, 24($a0)
    maddu $t6, $t9
    sw $t7, 28($a0)
    maddu $t7, $t9
    addiu $t8, $t8, -1
    addiu $a1, $a1, 32
    bnez $t8, 1b
    addiu $a0, $a0, 32
3:
    beqz $a2, 5f
    nop
4:
    lw $t0, 0($a1)
    addiu $a2, $a2, -1
    addiu $a1, $a1, 4
    sw $t0, 0($a0)
    addiu $a0, $a0, 4
    bnez $a2, 4b
    maddu $t0, $t9
5:
    FOLD
.size ermine_copy_sum_words, .-ermine_copy_sum_words
.purgem FOLD
.set pop
