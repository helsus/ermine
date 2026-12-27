//! Byte helpers for the packet path (`ermine-io`), with an assembly or NEON kernel where the target
//! has one. Without a checksum kernel the `None` returns fold away.

#[inline]
pub fn copy(dst: &mut [u8], src: &[u8]) {
    #[cfg(ermine_mips_asm)]
    crate::mips::copy(dst, src);
    #[cfg(not(ermine_mips_asm))]
    dst.copy_from_slice(src);
}

#[inline]
pub fn append(v: &mut Vec<u8>, src: &[u8]) {
    #[cfg(ermine_mips_asm)]
    crate::mips::append(v, src);
    #[cfg(not(ermine_mips_asm))]
    v.extend_from_slice(src);
}

#[inline]
pub fn checksum_words(bytes: &[u8]) -> Option<(u32, &[u8])> {
    #[cfg(ermine_mips_asm)]
    {
        crate::mips::checksum_words(bytes)
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        crate::arm64::checksum_words(bytes)
    }
    #[cfg(not(any(
        ermine_mips_asm,
        all(target_arch = "aarch64", target_endian = "little")
    )))]
    {
        let _ = bytes;
        None
    }
}

#[inline]
pub fn copy_checksum_words<'a>(dst: &mut [u8], src: &'a [u8]) -> Option<(u32, &'a [u8])> {
    #[cfg(ermine_mips_asm)]
    {
        crate::mips::copy_checksum_words(dst, src)
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        crate::arm64::copy_checksum_words(dst, src)
    }
    #[cfg(not(any(
        ermine_mips_asm,
        all(target_arch = "aarch64", target_endian = "little")
    )))]
    {
        let _ = (dst, src);
        None
    }
}
