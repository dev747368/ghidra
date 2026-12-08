package ghidra.app.plugin.exceptionhandlers.gcc;

import java.io.IOException;
import java.io.InputStream;

import ghidra.app.util.bin.BinaryReader;

public record DwarfEncodingMode(DwarfEHDataApplicationMode mode, DwarfEHDataDecodeFormat format, boolean isIndirect) {
    public static final DwarfEncodingMode OMITTED = new DwarfEncodingMode(DwarfEHDataApplicationMode.DW_EH_PE_omit,
            DwarfEHDataDecodeFormat.DW_EH_PE_omit, false);
    public static final DwarfEncodingMode DUMMY = new DwarfEncodingMode(null, null, false);

    public static DwarfEncodingMode read(BinaryReader reader) throws IOException {
        int code = reader.readNextUnsignedByte();
        return valueOf(code);
    }

    // public static DwarfEncodingMode read(InputStream is) throws IOException {
    //     int code = is.read();
    //     if (code == -1) {
    //         throw new IOException("Unexpected end of stream");
    //     }
    //     return valueOf(code);
    // }

    /**
     * Gets the exception handling encoding mode for the indicated code.
     * 
     * @param code the code
     * @return the encoding mode, never null
     */
    public static DwarfEncodingMode valueOf(int code) {
        if ((code & 0xFF) == 0xFF) {
            return OMITTED;
        }

        DwarfEHDataApplicationMode appMode = DwarfEHDataApplicationMode.valueOf(code & 0x70);
        DwarfEHDataDecodeFormat decodeFormat = DwarfEHDataDecodeFormat.valueOf(code & 0x0f);
        boolean isIndirect = (code & 0x80) == 0x80;

        if (appMode == null || decodeFormat == null) {
            return DUMMY;
        }
        return new DwarfEncodingMode(appMode, decodeFormat, isIndirect);
    }

    public boolean isOmitted() {
        return OMITTED.equals(this);
    }

    @Override 
    public String toString() {
        return "%s | %s%s".formatted(
                format != null ? format.name() : "unknown",
                mode != null ? mode.name() : "unknown",
                isIndirect ? " | indirect" : "");
    }

}
