# ChaCha20 for MIPS32r2 little-endian (o32 ABI), from RFC 8439.
# void ermine_chacha20_blocks(u32 state[16] /*a0*/, const u8 *in /*a1*/, u8 *out /*a2*/, size_t blocks /*a3*/)
# XORs blocks * 64 bytes of keystream into in, writing out (in == out is fine). state[12] (the counter)
# is advanced per block and written back. in and out may be unaligned: the aligned loop uses lw/sw, the other lwl/lwr/swl/swr.
#
# Columns 1-3 of the first column round do not involve the counter, so those quarter rounds run once per call
# and their results (Q words) wait in registers or the frame. A block loads 9 Q words, computes 77 quarter
# rounds with no loop (the ten double rounds are unrolled) and adds the input state while XORing the data.
#
# Words w0..w15: t0-t7, t8, t9, v0, v1, s0-s3. state[0] s4, state[4] s5, state[8] s6, counter s7, Q5 s8, Q10 gp, Q15 ra.
# Frame: s0-s8, gp, ra at 0..43; Q1 Q2 Q3 Q6 Q7 Q9 Q11 Q13 Q14 at 44..79.
        .set    push
        .set    mips32r2
        .set    noreorder
        .set    noat
        .set    nomacro
        .section .text.ermine_chacha20_blocks,"ax",@progbits
        .align  2
        .globl  ermine_chacha20_blocks
        .type   ermine_chacha20_blocks,@function

        # a += b; d = (d ^ a) <<< 16; c += d; b = (b ^ c) <<< 12;
        # a += b; d = (d ^ a) <<< 8;  c += d; b = (b ^ c) <<< 7
        .macro  QR a, b, c, d
        addu    \a, \a, \b
        xor     \d, \d, \a
        rotr    \d, \d, 16
        addu    \c, \c, \d
        xor     \b, \b, \c
        rotr    \b, \b, 20
        addu    \a, \a, \b
        xor     \d, \d, \a
        rotr    \d, \d, 24
        addu    \c, \c, \d
        xor     \b, \b, \c
        rotr    \b, \b, 25
        .endm
        # QR with the words read from sa, sb, sc, sd: the first use in a block.
        .macro  QRS a, b, c, d, sa, sb, sc, sd
        addu    \a, \sa, \sb
        xor     \d, \sd, \a
        rotr    \d, \d, 16
        addu    \c, \sc, \d
        xor     \b, \sb, \c
        rotr    \b, \b, 20
        addu    \a, \a, \b
        xor     \d, \d, \a
        rotr    \d, \d, 24
        addu    \c, \c, \d
        xor     \b, \b, \c
        rotr    \b, \b, 25
        .endm
        .macro  DROUND
        QR      $t0, $t4, $t8, $s0
        QR      $t1, $t5, $t9, $s1
        QR      $t2, $t6, $v0, $s2
        QR      $t3, $t7, $v1, $s3
        QR      $t0, $t5, $v0, $s3
        QR      $t1, $t6, $v1, $s0
        QR      $t2, $t7, $t8, $s1
        QR      $t3, $t4, $t9, $s2
        .endm
        # Finalize word i: x += p (a register), ^= data, store.
        .macro  FR i, x, p
        lw      $at, 4*\i($a1)
        addu    \x, \x, \p
        xor     \x, \x, $at
        sw      \x, 4*\i($a2)
        .endm
        # Finalize word i with state[i] from memory; t is a dead register.
        .macro  FM i, x, t
        lw      $at, 4*\i($a0)
        lw      \t, 4*\i($a1)
        addu    \x, \x, $at
        xor     \x, \x, \t
        sw      \x, 4*\i($a2)
        .endm
        .macro  FRU i, x, p
        lwr     $at, 4*\i($a1)
        lwl     $at, 4*\i+3($a1)
        addu    \x, \x, \p
        xor     \x, \x, $at
        swr     \x, 4*\i($a2)
        swl     \x, 4*\i+3($a2)
        .endm
        .macro  FMU i, x, t
        lw      $at, 4*\i($a0)
        lwr     \t, 4*\i($a1)
        lwl     \t, 4*\i+3($a1)
        addu    \x, \x, $at
        xor     \x, \x, \t
        swr     \x, 4*\i($a2)
        swl     \x, 4*\i+3($a2)
        .endm
        # top: loads the Q words; body: the rounds and finalize. The first
        # block has the Q words in registers and starts at body.
        # The store hint is on the input: packets are sealed and opened in place.
        .macro  BLOCKS top, body, fr, fm
\top:
        pref    1, 0($a1)
        pref    1, 32($a1)
        lw      $t1, 44($sp)
        lw      $t2, 48($sp)
        lw      $t3, 52($sp)
        lw      $t6, 56($sp)
        lw      $t7, 60($sp)
        lw      $t9, 64($sp)
        lw      $v1, 68($sp)
        lw      $s1, 72($sp)
        lw      $s2, 76($sp)
\body:
        QRS     $t0, $t4, $t8, $s0, $s4, $s5, $s6, $s7
        QRS     $t0, $t5, $v0, $s3, $t0, $s8, $gp, $ra
        QR      $t1, $t6, $v1, $s0
        QR      $t2, $t7, $t8, $s1
        QR      $t3, $t4, $t9, $s2
        DROUND
        DROUND
        DROUND
        DROUND
        DROUND
        DROUND
        DROUND
        DROUND
        DROUND
        \fr     0, $t0, $s4
        \fr     4, $t4, $s5
        \fr     8, $t8, $s6
        \fr     12, $s0, $s7
        \fm     1, $t1, $t0
        \fm     2, $t2, $t0
        \fm     3, $t3, $t0
        \fm     5, $t5, $t0
        \fm     6, $t6, $t0
        \fm     7, $t7, $t0
        \fm     9, $t9, $t0
        \fm     10, $v0, $t0
        \fm     11, $v1, $t0
        \fm     13, $s1, $t0
        \fm     14, $s2, $t0
        \fm     15, $s3, $t0
        addiu   $a3, $a3, -1
        addiu   $a1, $a1, 64
        addiu   $a2, $a2, 64
        bnez    $a3, \top\()b
        addiu   $s7, $s7, 1
        .endm

ermine_chacha20_blocks:
        beqz    $a3, 9f
        nop
        addiu   $sp, $sp, -80
        pref    1, 0($a1)
        pref    1, 32($a1)
        sw      $s0, 0($sp)
        sw      $s1, 4($sp)
        sw      $s2, 8($sp)
        sw      $s3, 12($sp)
        sw      $s4, 16($sp)
        sw      $s5, 20($sp)
        sw      $s6, 24($sp)
        sw      $s7, 28($sp)
        sw      $s8, 32($sp)
        sw      $gp, 36($sp)
        sw      $ra, 40($sp)
        lw      $s4, 0($a0)
        lw      $t1, 4($a0)
        lw      $t2, 8($a0)
        lw      $t3, 12($a0)
        lw      $s5, 16($a0)
        lw      $t5, 20($a0)
        lw      $t6, 24($a0)
        lw      $t7, 28($a0)
        lw      $s6, 32($a0)
        lw      $t9, 36($a0)
        lw      $v0, 40($a0)
        lw      $v1, 44($a0)
        lw      $s7, 48($a0)
        lw      $s1, 52($a0)
        lw      $s2, 56($a0)
        lw      $s3, 60($a0)
        QR      $t1, $t5, $t9, $s1
        QR      $t2, $t6, $v0, $s2
        QR      $t3, $t7, $v1, $s3
        sw      $t1, 44($sp)
        sw      $t2, 48($sp)
        sw      $t3, 52($sp)
        sw      $t6, 56($sp)
        sw      $t7, 60($sp)
        sw      $t9, 64($sp)
        sw      $v1, 68($sp)
        sw      $s1, 72($sp)
        sw      $s2, 76($sp)
        move    $s8, $t5
        move    $gp, $v0
        or      $at, $a1, $a2
        andi    $at, $at, 3
        bnez    $at, 4f
        move    $ra, $s3
        b       2f
        nop
        BLOCKS  1, 2, FR, FM
8:
        sw      $s7, 48($a0)
        lw      $s0, 0($sp)
        lw      $s1, 4($sp)
        lw      $s2, 8($sp)
        lw      $s3, 12($sp)
        lw      $s4, 16($sp)
        lw      $s5, 20($sp)
        lw      $s6, 24($sp)
        lw      $s7, 28($sp)
        lw      $s8, 32($sp)
        lw      $gp, 36($sp)
        lw      $ra, 40($sp)
        addiu   $sp, $sp, 80
9:
        jr      $ra
        nop
        BLOCKS  3, 4, FRU, FMU
        b       8b
        nop
        .size   ermine_chacha20_blocks, .-ermine_chacha20_blocks
        .set    pop
