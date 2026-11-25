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
package ghidra.app.util.bin.format.dwarf;

import java.io.IOException;

import ghidra.app.util.bin.BinaryReader;
import ghidra.program.model.data.*;

/**
 * A tuple of length (of a thing in a dwarf stream) and size of integers used in the dwarf section.
 *  
 * @param length the length of the following item 
 * @param intSize the size of integers used in the following item
 * @param lenLength length of the length value itself
 */
public record DWARFLengthValue(long length, int intSize, int lenLength) {
	/**
	 * Read a variable-length length value from the stream.
	 * <p>
	 * The length value will either occupy 4 (int32) or 12 bytes (int32 flag + int64 length) and
	 * as a side-effect signals the size integer values occupy.
	 * 
	 * @param reader {@link BinaryReader} stream to read from
	 * @return new {@link DWARFLengthValue}, never null
	 * @throws IOException if io error
	 */
	public static DWARFLengthValue read(BinaryReader reader) throws IOException {
		return read(reader, false, false, true);
	}

	/**
	 * Read a variable-length length value from the stream.
	 * <p>
	 * The length value will either occupy 4 (int32) or 12 bytes (int32 flag + int64 length) and
	 * as a side-effect signals the size integer values occupy.
	 * 
	 * @param reader {@link BinaryReader} stream to read from
	 * @param defaultPointerSize size in bytes of pointers in the program 
	 * @return new {@link DWARFLengthValue}, or null if the stream was just zero-padded data
	 * @throws IOException if io error
	 */
	public static DWARFLengthValue read(BinaryReader reader, int defaultPointerSize)
			throws IOException {
		return read(reader, true, reader.isBigEndian() && defaultPointerSize == 8, false);
	}

	/**
	 * Read a variable-length length value from the stream.
	 * <p>
	 * The length value will either occupy 4 (int32) or 12 bytes (int32 flag + int64 length), or
	 * 8 bytes if MIPS64BE hack, and as a side-effect signals the size integer values occupy.
	 * 
	 * @param reader {@link BinaryReader} stream to read from
	 * @param checkForZeroPadding boolean flag, if true and the stream only contains zero-valued
	 *   bytes from the current position to the end of the stream, the zero values will be
	 *   consumed and a null will be returned 
	 * @param checkForMIPSBE64Hack boolean flag, if true and the stream is big-endian, a 
	 *   non-standard 64 bit mips length value will be detected and read
	 * @param allowZeroResult boolean flag, if true, a length value of 0 can be returned, otherwise
	 *   a zero length value will cause an exception
	 * @return new {@link DWARFLengthValue}, or null if the stream was just zero-padded data
	 * @throws IOException if io error
	 */
	public static DWARFLengthValue read(BinaryReader reader, boolean checkForZeroPadding,
			boolean checkForMIPSBE64Hack, boolean allowZeroResult) throws IOException {

		int intSize = 4;
		int lenLength = 4;
		long startOffset = reader.getPointerIndex();

		long length = reader.readNextUnsignedInt();

		if (length == 0xffff_ffffL /* max uint32 */) {
			// Length of 0xffffffff implies 64-bit DWARF format
			// Mostly untested as there is no easy way to force the compiler
			// to generate this
			length = reader.readNextLong();
			intSize = 8;
			lenLength = 4 + 8;
		}
		else if (length >= 0xffff_fff0L) {
			// Length of 0xfffffff0 or greater is reserved for DWARF
			throw new IOException(
				"Reserved DWARF length value: %x. Unknown extension.".formatted(length));
		}
		else if (length == 0) {
			if (checkForZeroPadding && isAllZerosUntilEOF(reader)) {
				// hack to handle trailing padding at end of section.  (similar to the check for
				// unexpectedTerminator in readDIEs(), when padding occurs inside the bounds
				// of the compile unit's range after the end of the root DIE's children)
				reader.setPointerIndex(reader.length());
				return null;
			}

			// Test for special case of weird BE MIPS 64bit length value.
			// Instead of following DWARF std (a few lines above with length == MAX_INT),
			// it writes a raw 64bit long (BE). The upper 32 bits (already read as length) will 
			// always be 0 since super-large binaries from that system weren't really possible.
			// The next 32 bits will be the remainder of the value.
			if (checkForMIPSBE64Hack) {
				length = reader.readUnsignedInt(reader.getPointerIndex()); // peek
				if (length != 0) {
					intSize = 8;
					lenLength = 8;
					reader.setPointerIndex(reader.getPointerIndex() + 4/*sizeof int32*/);
				}
			}
		}

		if (!allowZeroResult && length == 0) {
			throw new IOException("Invalid DWARF length 0 at 0x%x".formatted(startOffset));
		}

		return new DWARFLengthValue(length, intSize, lenLength);
	}

	private static boolean isAllZerosUntilEOF(BinaryReader reader) throws IOException {
		reader = reader.clone();
		while (reader.hasNext()) {
			if (reader.readNextByte() != 0) {
				return false;
			}
		}
		return true;
	}

	public DataType getDataType(CategoryPath cp) {
		if (lenLength == 4 + 8) {
			Structure struct = new StructureDataType(cp, "DWARFLength", 0);
			struct.add(UInt32TDataType.dataType, "length_escape", null);
			struct.add(UInt64TDataType.dataType, "length", null);
			return struct;
		}
		else {
			return lenLength == 4 ? UInt32TDataType.dataType : UInt64TDataType.dataType;
		}
	}

}
