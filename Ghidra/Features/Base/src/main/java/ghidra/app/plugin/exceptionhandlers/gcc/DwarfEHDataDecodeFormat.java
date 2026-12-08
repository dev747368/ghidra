/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.plugin.exceptionhandlers.gcc;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Int16TDataType;
import ghidra.program.model.data.Int32TDataType;
import ghidra.program.model.data.Int64TDataType;
import ghidra.program.model.data.LEB128;
import ghidra.program.model.data.SignedLeb128DataType;
import ghidra.program.model.data.UInt16TDataType;
import ghidra.program.model.data.UInt32TDataType;
import ghidra.program.model.data.UInt64TDataType;
import ghidra.program.model.data.UnsignedLeb128DataType;

/**
 * Exception handling data decoding formats.
 * See the <a href=
 * "https://refspecs.linuxfoundation.org/LSB_5.0.0/LSB-Core-generic/LSB-Core-generic/dwarfext.html">Linux
 * Standard Base DWARF extensions specification</a> for details.
 */
public enum DwarfEHDataDecodeFormat {
	// @formatter:off
	DW_EH_PE_absptr(0x00, -1, null),
	DW_EH_PE_uleb128(0x01, -1, UnsignedLeb128DataType.dataType),
	DW_EH_PE_udata2(0x02, 2, UInt16TDataType.dataType),
	DW_EH_PE_udata4(0x03, 4, UInt32TDataType.dataType),
	DW_EH_PE_udata8(0x04, 8, UInt64TDataType.dataType),
	DW_EH_PE_signed(0x08, -1, null), // This is a flag, not a format
	DW_EH_PE_sleb128(0x09, -1, SignedLeb128DataType.dataType),
	DW_EH_PE_sdata2(0x0a, 2, Int16TDataType.dataType),
	DW_EH_PE_sdata4(0x0b, 4, Int32TDataType.dataType),
	DW_EH_PE_sdata8(0x0c, 8, Int64TDataType.dataType),
	DW_EH_PE_omit(0x0f, -1, null);
	// @formatter:on

	private final int code;
	private final int size;
	private final DataType dataType;

	private DwarfEHDataDecodeFormat(int code, int size, DataType dataType) {
		this.code = code;
		this.size = size;
		this.dataType = dataType;
	}

	/**
	 * Get the code for this decode format.
	 * 
	 * @return the identifier code
	 */
	public int getCode() {
		return code;
	}

	/**
	 * Get the size of this decode format.
	 * 
	 * @return the size in bytes
	 */
	public int getSize() {
		return size;
	}

	/**
	 * Get the data type for this decode format.
	 * 
	 * @return the data type
	 */
	public DataType getDataType(DwarfEHDecoderContext context) {
		return dataType != null ? dataType : switch (this) {
			case DW_EH_PE_absptr -> AbstractIntegerDataType.getUnsignedFixedLenDataType(size);
			case DW_EH_PE_omit -> null;
			default -> throw new IllegalStateException("Unsupported decode format: " + this);
		};
	}

	/**
	 * Gets the exception handling decode format for the indicated code.
	 * 
	 * @param code the code
	 * @return the decode format
	 */
	public static DwarfEHDataDecodeFormat valueOf(int code) {
		for (DwarfEHDataDecodeFormat mod : DwarfEHDataDecodeFormat.values()) {
			if (mod.code == code) {
				return mod;
			}
		}
		return null;
	}

	public long read(BinaryReader reader, DwarfEHDecoderContext context) throws IOException {
		int size = getSize();
		if (size > 0) {
			boolean isSigned = (code & DW_EH_PE_signed.code) == DW_EH_PE_signed.code;
			return isSigned ? reader.readNextValue(size) : reader.readNextUnsignedValue(size);
		}
		return switch (this) {
			case DW_EH_PE_absptr -> reader.readNextUnsignedValue(context.ptrSize());
			case DW_EH_PE_uleb128 -> reader.readNext(LEB128::unsigned);
			case DW_EH_PE_sleb128 -> reader.readNext(LEB128::signed);
			case DW_EH_PE_omit -> 0; // TODO: Should this throw an exception instead?
			default -> throw new IOException("Unsupported decode format: " + this);
		};
	}

}
