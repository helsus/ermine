/* Preprocessed little-endian MIPS32r2 variant from WireGuard zinc.
 * Source: https://git.zx2c4.com/wireguard-linux-compat/tree/src/crypto/zinc/poly1305/poly1305-mips.S
 * Original copyright/license retained below. Changed: symbol prefix, and a loop with prefetch
 * for aligned input. */
.set push
.set mips32r2
/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Copyright (C) 2016-2018 Rene van Dorst <opensource@vdorst.com> All Rights Reserved.
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */
.text
/* Opaque buffer layout: R[0..3], CA, H[0..4] */
.set noat
/* One block: h += m ($s0,$s4,$v1,$t9), h *= r. Caller adds $s5 to $v0. */
.macro POLY32_BLOCK
 /* h0 = (u32)(d0 = (u64)h0 + inp[0] + c 'Carry_previous cycle'); */
 addu $t0, $v0
 sltu $v0, $t0, $v0
 addu $s0, $t0
 sltu $t0, $s0, $t0
 addu $v0, $t0
 /* h1 = (u32)(d1 = (u64)h1 + (d0 >> 32) + inp[4]); */
 addu $t1, $v0
 sltu $v0, $t1, $v0
 addu $s4, $t1
 sltu $t1, $s4, $t1
 addu $v0, $t1
 /* h2 = (u32)(d2 = (u64)h2 + (d1 >> 32) + inp[8]); */
 addu $t2, $v0
 sltu $v0, $t2, $v0
 addu $v1, $t2
 sltu $t2, $v1, $t2
 addu $v0, $t2
 /* h3 = (u32)(d3 = (u64)h3 + (d2 >> 32) + inp[12]); */
 addu $t3, $v0
 sltu $v0, $t3, $v0
 addu $t9, $t3
 sltu $t3, $t9, $t3
 addu $v0, $t3
 /* h4 += (u32)(d3 >> 32) + padbit; */
 addu $t4, $a3
 addu $s5, $t4, $v0
 multu $s0, $t5
 maddu $s4, $s3
 maddu $v1, $s2
 maddu $t9, $s1
 mfhi $v0
 mflo $t0
 multu $s0, $t6
 maddu $s4, $t5
 maddu $v1, $s3
 maddu $t9, $s2
 maddu $s5, $s1
 maddu $v0, $at
 mfhi $v0
 mflo $t1
 multu $s0, $t7
 maddu $s4, $t6
 maddu $v1, $t5
 maddu $t9, $s3
 maddu $s5, $s2
 maddu $v0, $at
 mfhi $v0
 mflo $t2
 mul $t4, $s5, $t5
 multu $s0, $t8
 maddu $s4, $t7
 maddu $v1, $t6
 maddu $t9, $t5
 maddu $s5, $s3
 maddu $v0, $at
 mfhi $v0
 mflo $t3
 addiu $a1, 16
 /* h4 += (u32)(d3 >> 32); */
 addu $s5, $t4, $v0
 /* h4 &= 3 */
 andi $t4, $s5, 3
 /* c = (h4 >> 2) + (h4 & ~3U); */
 srl $v0, $s5, 2
 ins $s5, $zero, 0, 2
.endm
.align 4
.globl ermine_poly32_blocks
.ent ermine_poly32_blocks
ermine_poly32_blocks:
.set noreorder
 /* branch delay slots below are filled by hand */
 .frame $sp, 32, $ra
 ins $a2, $zero, 0, 4
 addiu $sp, -(32)
 beqz $a2, .Lermine_poly32_blocks_end
 addu $a2, $a1
 lw $t5, ( 0 + (0*4)) ($a0)
 lw $t6, ( 0 + (1*4)) ($a0)
 lw $t7, ( 0 + (2*4)) ($a0)
 lw $t8, ( 0 + (3*4)) ($a0)
 sw $s0, 0($sp)
 sw $s1, 4($sp)
 sw $s2, 8($sp)
 sw $s3, 12($sp)
 sw $s4, 16($sp)
 sw $s5, 20($sp)
 lw $v0, (16 ) ($a0)
 lw $t0, (20 + (0*4)) ($a0)
 lw $t1, (20 + (1*4)) ($a0)
 lw $t2, (20 + (2*4)) ($a0)
 lw $t3, (20 + (3*4)) ($a0)
 lw $t4, (20 + (4*4)) ($a0)
 /* Sx = Rx + (Rx >> 2) */
 srl $s1, $t6, 2
 srl $s2, $t7, 2
 srl $s3, $t8, 2
 addu $s1, $t6
 addu $s2, $t7
 addu $s3, $t8
 /* word-aligned input: whole-word loads; alignment is public */
 andi $v1, $a1, 3
 bnez $v1, .Lpoly1305_loop
 addiu $at, $zero, 1
 /* the 1004K has no hardware prefetcher; hint 1 is for a store, as open decrypts in place next */
 pref 1, 32($a1)
 pref 1, 64($a1)
.Lpoly1305_aligned:
 pref 1, 96($a1)
 lw $s0, 0($a1)
 lw $s4, 4($a1)
 lw $v1, 8($a1)
 lw $t9, 12($a1)
 POLY32_BLOCK
 bne $a1, $a2, .Lpoly1305_aligned
 addu $v0, $s5
 b .Lpoly1305_done
 lw $s0, 0($sp)
.Lpoly1305_loop:
 lwl $s0, 0+3($a1)
 lwl $s4, 4+3($a1)
 lwl $v1, 8+3($a1)
 lwl $t9,12+3($a1)
 lwr $s0, 0+0($a1)
 lwr $s4, 4+0($a1)
 lwr $v1, 8+0($a1)
 lwr $t9,12+0($a1)
 POLY32_BLOCK
 bne $a1, $a2, .Lpoly1305_loop
 addu $v0, $s5
 lw $s0, 0($sp)
.Lpoly1305_done:
 lw $s1, 4($sp)
 lw $s2, 8($sp)
 lw $s3, 12($sp)
 lw $s4, 16($sp)
 lw $s5, 20($sp)
 sw $v0, (16 ) ($a0)
 sw $t0, (20 + (0*4)) ($a0)
 sw $t1, (20 + (1*4)) ($a0)
 sw $t2, (20 + (2*4)) ($a0)
 sw $t3, (20 + (3*4)) ($a0)
 sw $t4, (20 + (4*4)) ($a0)
.Lermine_poly32_blocks_end:
 jr $ra
 addiu $sp, 32
.set reorder
.end ermine_poly32_blocks
.set at
/* Input arguments CTX=$a0, MAC=$a1, NONCE=$a2 */
.set noat
.align 4
.globl ermine_poly32_emit
.ent ermine_poly32_emit
ermine_poly32_emit:
 /* load Hx and Carry */
 lw $v0, (16 ) ($a0)
 lw $t0, (20 + (0*4)) ($a0)
 lw $t1, (20 + (1*4)) ($a0)
 lw $t2, (20 + (2*4)) ($a0)
 lw $t3, (20 + (3*4)) ($a0)
 lw $t4, (20 + (4*4)) ($a0)
 /* Add left over carry */
 addu $t0, $v0
 sltu $v0, $t0, $v0
 addu $t1, $v0
 sltu $v0, $t1, $v0
 addu $t2, $v0
 sltu $v0, $t2, $v0
 addu $t3, $v0
 sltu $v0, $t3, $v0
 addu $t4, $v0
 /* compare to modulus by computing h + -p */
 addiu $t5, $t0, 5
 sltu $v0, $t5, $t0
 addu $t6, $t1, $v0
 sltu $v0, $t6, $t1
 addu $t7, $t2, $v0
 sltu $v0, $t7, $t2
 addu $t8, $t3, $v0
 sltu $v0, $t8, $t3
 addu $t9, $t4, $v0
 srl $at, $t9, 2
 /* if there was carry into 131st bit, h3:h0 = g3:g0 */
 movn $t0, $t5, $at
 movn $t1, $t6, $at
 movn $t2, $t7, $at
 movn $t3, $t8, $at
 lwl $t5, 0+3($a2)
 lwl $t6, 4+3($a2)
 lwl $t7, 8+3($a2)
 lwl $t8,12+3($a2)
 lwr $t5, 0+0($a2)
 lwr $t6, 4+0($a2)
 lwr $t7, 8+0($a2)
 lwr $t8,12+0($a2)
 /* mac = (h + nonce) % (2^128) */
 addu $t0, $t5
 sltu $v0, $t0, $t5
 addu $t1, $v0
 sltu $v0, $t1, $v0
 addu $t1, $t6
 sltu $t6, $t1, $t6
 addu $v0, $t6
 addu $t2, $v0
 sltu $v0, $t2, $v0
 addu $t2, $t7
 sltu $t7, $t2, $t7
 addu $v0, $t7
 addu $t3, $v0
 addu $t3, $t8
 swl $t0, 0+3($a1)
 swl $t1, 4+3($a1)
 swl $t2, 8+3($a1)
 swl $t3,12+3($a1)
 swr $t0, 0+0($a1)
 swr $t1, 4+0($a1)
 swr $t2, 8+0($a1)
 swr $t3,12+0($a1)
 jr $ra
.end ermine_poly32_emit
/* Input arguments CTX=$a0, KEY=$a1 */
.align 4
.globl ermine_poly32_init
.ent ermine_poly32_init
ermine_poly32_init:
 lwl $t0, 0+3($a1)
 lwl $t1, 4+3($a1)
 lwl $t2, 8+3($a1)
 lwl $t3,12+3($a1)
 lwr $t0, 0+0($a1)
 lwr $t1, 4+0($a1)
 lwr $t2, 8+0($a1)
 lwr $t3,12+0($a1)
 sw $zero, (16 ) ($a0)
 sw $zero, (20 + (0*4)) ($a0)
 sw $zero, (20 + (1*4)) ($a0)
 sw $zero, (20 + (2*4)) ($a0)
 sw $zero, (20 + (3*4)) ($a0)
 sw $zero, (20 + (4*4)) ($a0)
 lui $t4, 0x0FFF
 ori $t4, 0xFFFC
 ext $t0, $t0, 0, (32-4)
 and $t1, $t4
 and $t2, $t4
 and $t3, $t4
 sw $t0, ( 0 + (0*4)) ($a0)
 sw $t1, ( 0 + (1*4)) ($a0)
 sw $t2, ( 0 + (2*4)) ($a0)
 sw $t3, ( 0 + (3*4)) ($a0)
 jr $ra
.end ermine_poly32_init

.set pop
