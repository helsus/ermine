// ermine_poly1305_blocks(poly, p, n): n whole blocks at p. h is in 32-bit limbs, r in 28-bit limbs.
// Bits from 2^128 up stay in x5 (below 2^32) between blocks.
.text
.p2align 6
.globl ermine_poly1305_blocks
.type ermine_poly1305_blocks, %function
ermine_poly1305_blocks:
	cbz x2, 2f
	stp x19, x20, [sp, #-48]!
	stp x21, x22, [sp, #16]
	stp x23, x24, [sp, #32]
	ldp x3, x4, [x0]
	ldp x5, x6, [x0, #16]
	ldr x8, [x0, #32]
	lsr x7, x6, #32
	lsr x9, x8, #32
	add w10, w7, w7, lsr #2
	add w11, w8, w8, lsr #2
	add w12, w9, w9, lsr #2
1:
	ldp x13, x15, [x1], #16
	adds x13, x13, x3
	adcs x15, x15, x4
	adc x17, x5, xzr
	lsr x14, x13, #32
	add x17, x17, #1
	lsr x16, x15, #32
	umull x23, w17, w6
	umull x19, w13, w6
	umull x20, w13, w7
	umull x21, w13, w8
	umull x22, w13, w9
	umaddl x19, w14, w12, x19
	umaddl x20, w14, w6, x20
	umaddl x21, w14, w7, x21
	umaddl x22, w14, w8, x22
	umaddl x19, w15, w11, x19
	umaddl x20, w15, w12, x20
	umaddl x21, w15, w6, x21
	umaddl x22, w15, w7, x22
	umaddl x19, w16, w10, x19
	umaddl x20, w16, w11, x20
	umaddl x21, w16, w12, x21
	umaddl x22, w16, w6, x22
	umaddl x20, w17, w10, x20
	umaddl x21, w17, w11, x21
	umaddl x22, w17, w12, x22
	lsr x24, x23, #2
	and x23, x23, #3
	add x24, x24, x24, lsl #2
	add x19, x19, x24
	adds x3, x19, x20, lsl #32
	lsr x24, x20, #32
	adc x4, x21, x24
	adds x4, x4, x22, lsl #32
	lsr x24, x22, #32
	adc x5, x23, x24
	sub x2, x2, #1
	cbnz x2, 1b
	and x24, x5, #-4
	add x24, x24, x5, lsr #2
	and x5, x5, #3
	adds x3, x3, x24
	adcs x4, x4, xzr
	adc x5, x5, xzr
	stp x3, x4, [x0]
	str x5, [x0, #16]
	ldp x21, x22, [sp, #16]
	ldp x23, x24, [sp, #32]
	ldp x19, x20, [sp], #48
2:
	ret
.size ermine_poly1305_blocks, .-ermine_poly1305_blocks
