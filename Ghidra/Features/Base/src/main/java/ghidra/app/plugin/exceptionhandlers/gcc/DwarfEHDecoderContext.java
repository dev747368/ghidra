package ghidra.app.plugin.exceptionhandlers.gcc;

import ghidra.program.model.listing.Program;

public record DwarfEHDecoderContext(Program program, int ptrSize) {

}
