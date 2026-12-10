// Open the function comparison window of Ghidra on the fixed function, for
// fixtures/views/ghidra.sh. Version Tracking shows the same panels for a
// match. Run in the CodeBrowser of the earlier program, with these settings
// in the environment, as a script of the window takes no arguments:
//
//   VIEW_BEFORE  the start of the function in this program, in hex
//   VIEW_AFTER   the start of the function in after.so, in hex
//@category Hereticus

import ghidra.app.script.GhidraScript;
import ghidra.app.services.FunctionComparisonService;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

public class HereticusCompare extends GhidraScript {

    @Override
    protected void run() throws Exception {
        DomainFile file = state.getProject().getProjectData().getRootFolder().getFile("after.so");
        Program after = (Program) file.getDomainObject(this, false, false, monitor);
        Function left = functionAt(currentProgram, System.getenv("VIEW_BEFORE"));
        Function right = functionAt(after, System.getenv("VIEW_AFTER"));
        state.getTool().getService(FunctionComparisonService.class).createComparison(left, right);
    }

    private static Function functionAt(Program program, String hex) {
        Address address = program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(Long.parseUnsignedLong(hex, 16));
        Function function = program.getFunctionManager().getFunctionAt(address);
        if (function == null) {
            throw new IllegalArgumentException("no function at " + address + " of " + program.getName());
        }
        return function;
    }
}
