package hereticus;

import java.util.Optional;

import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;

/**
 * Which Ghidra languages hereticus reads, and the instruction set to give it
 * for a raw image of each.
 */
public final class Architectures {

	private Architectures() {
	}

	/**
	 * The instruction set hereticus reads a raw image of `language` as, or
	 * nothing where hereticus cannot read the language.
	 */
	public static Optional<InstructionSet> of(Language language) {
		return of(language.getLanguageDescription());
	}

	/** The same, from a language that a loader offers before it makes a program. */
	public static Optional<InstructionSet> of(LanguageDescription language) {
		return of(language.getProcessor().toString(), language.getEndian().isBigEndian(),
			language.getSize(), language.getVariant());
	}

	/**
	 * The same, from the parts of a language ID, as `ARM:LE:32:Cortex`.
	 *
	 * A Cortex-M part runs only Thumb-2, so its raw image is Thumb-2. Another
	 * ARM image is read as A32, as `--arch` reads it by default. A big-endian
	 * ARM language whose instructions are little endian, as
	 * `ARM:LEBE:32:v8LEInstruction`, reads BE8; one whose instructions are big
	 * endian too, BE32, is not read.
	 */
	public static Optional<InstructionSet> of(String processor, boolean bigEndian, int size,
			String variant) {
		switch (processor) {
			case "ARM":
				boolean thumb = variant.contains("Cortex");
				if (size != 32) {
					return Optional.empty();
				}
				if (bigEndian) {
					if (!variant.contains("LEInstruction")) {
						return Optional.empty();
					}
					return Optional.of(thumb ? InstructionSet.THUMB2_BE8 : InstructionSet.ARM32_BE8);
				}
				return Optional.of(thumb ? InstructionSet.THUMB2 : InstructionSet.ARM32);
			case "AARCH64":
				return bigEndian || size != 64 ? Optional.empty()
						: Optional.of(InstructionSet.AARCH64);
			case "MIPS":
				// The R6 and microMIPS variants encode other instructions.
				if (size == 64) {
					return mips64(bigEndian, variant);
				}
				if (size != 32 || !variant.equals("default")) {
					return Optional.empty();
				}
				return Optional.of(bigEndian ? InstructionSet.MIPS32_BE : InstructionSet.MIPS32);
			default:
				return Optional.empty();
		}
	}

	/**
	 * The set of a 64-bit MIPS language: n64, or n32 where the language has
	 * 32-bit addresses, as `MIPS:BE:64:64-32addr`.
	 */
	private static Optional<InstructionSet> mips64(boolean bigEndian, String variant) {
		switch (variant) {
			case "default":
				return Optional.of(bigEndian ? InstructionSet.MIPS64_BE : InstructionSet.MIPS64);
			case "64-32addr":
				return Optional.of(bigEndian ? InstructionSet.MIPS_N32_BE : InstructionSet.MIPS_N32);
			default:
				return Optional.empty();
		}
	}
}
