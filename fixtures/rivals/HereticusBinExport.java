// Export the current program for BinDiff, and list its functions. Run by
// `fixtures/rivals_bindiff.sh`.
//
// The argument names a folder. This script writes two files in it, named for
// the program: `<name>.BinExport`, which BinDiff reads, and
// `<name>.functions.json`, which `fixtures/rivals/bindiff.py` reads. BinDiff
// lists only the pairs it makes, so the second file tells which functions it
// left with no partner. Each address of the BinExport is an address of
// Ghidra, and the JSON file gives the bases that turn it into the address of
// the file:
//
//   {"image_base": 65536, "linked_base": 0, "functions": [66560, ...]}
//@category Hereticus

import java.io.File;
import java.io.PrintWriter;

import com.google.security.binexport.BinExportExporter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

public class HereticusBinExport extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: OUTPUT_FOLDER");
		}
		Program program = currentProgram;
		File folder = new File(args[0]);
		File export = new File(folder, program.getName() + ".BinExport");
		if (!new BinExportExporter().export(export, program, null, monitor)) {
			throw new IllegalStateException("BinExport could not export " + program.getName());
		}
		writeFunctions(new File(folder, program.getName() + ".functions.json"), program);
	}

	/** Whether a function has code of its own, as HereticusVersionTracking counts it. */
	private static boolean hasCode(Function function) {
		return !function.isThunk() && !function.isExternal();
	}

	/**
	 * Ghidra loads a shared object at 0x10000 and not at the address it is
	 * linked at, so the file gives both.
	 */
	private static void writeFunctions(File path, Program program) throws Exception {
		long imageBase = program.getImageBase().getOffset();
		String linked = program.getOptions(Program.PROGRAM_INFO)
				.getString("ELF Original Image Base", null);
		long linkedBase = linked == null ? imageBase : Long.decode(linked);
		try (PrintWriter out = new PrintWriter(path, "UTF-8")) {
			out.printf("{\"image_base\": %d, \"linked_base\": %d, \"functions\": [", imageBase,
				linkedBase);
			String separator = "";
			for (Function function : program.getFunctionManager().getFunctions(true)) {
				if (hasCode(function)) {
					out.printf("%s%d", separator, function.getEntryPoint().getOffset());
					separator = ", ";
				}
			}
			out.println("]}");
		}
	}
}
