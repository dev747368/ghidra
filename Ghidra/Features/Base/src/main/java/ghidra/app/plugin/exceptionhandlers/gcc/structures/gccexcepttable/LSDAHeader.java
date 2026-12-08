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
package ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable;

import java.io.IOException;

import ghidra.app.cmd.comments.SetCommentCmd;
import ghidra.app.plugin.exceptionhandlers.gcc.*;
import ghidra.app.plugin.exceptionhandlers.gcc.datatype.DwarfEncodingModeDataType;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.DecodedValue;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.FrameRecordContainer;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.LEB128Info;
import ghidra.app.util.bin.MemoryByteProvider;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.Msg;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Defines the bounds of exception unwinding support, within a function,
 * and unwind procedures.
 * * lpStartAddr is the program address where support begins. This value is
 *   encoded according to lpStartEncoding.
 * * ttypeAddr is the location-relative program address, encoded per
 *   ttypeEncoding, of the associated C++ types table (types of thrown values).
 */
public class LSDAHeader {

	static final int OMITTED_ENCODING_TYPE = 0xFF;

	private final Address address;

	private DwarfEncodingMode lpStartEncoding = DwarfEncodingMode.OMITTED;
	private Address lpStartAddr;
	private DwarfEncodingMode ttypeEncoding = DwarfEncodingMode.OMITTED;
	private long ttypeOffset;
	private LEB128Info ttypeOffsetInfo;
	private Address ttypeAddr = Address.NO_ADDRESS;
	private DwarfEncodingMode callSiteTableEncoding = DwarfEncodingMode.OMITTED;
	private int callSiteTableLength;
	private LEB128Info callSiteTableLengthInfo;
	private long headerSize;
	private AddressRange tableBounds;
	private Address nextAddress;
	private long callSiteTableHeaderSize;

	private DecodedValue lpStartPointerValue;

	public LSDAHeader(Address address) {
		this.address = address;
	}

	/**
	 * Deserializes this LSDA header from its starting address.
	 * @throws MemoryAccessException if memory for the header couldn't be read.
	 * @throws IOException if a required DWARF-encoded value cannot be decoded
	 */
	public void read(FrameRecordContainer container, TaskMonitor monitor, RegionDescriptor region)
			throws MemoryAccessException, IOException {
		if (address == null || monitor.isCancelled()) {
			return;
		}
		Program program = container.getProgram();

		BinaryReader reader = new BinaryReader(
			new MemoryByteProvider(program.getMemory(), address),
			!program.getMemory().isBigEndian());

		lpStartEncoding = reader.readNext(DwarfEncodingMode::read);

		DwarfEHDecoder lpDecoder = DwarfDecoderFactory.getDecoder(lpStartEncoding);
		if (lpStartEncoding.format() == DwarfEHDataDecodeFormat.DW_EH_PE_omit) {
			lpStartAddr = region.getRangeStart();
		}
		else {
			Address valueAddress = address.add(reader.getPointerIndex());
			DwarfDecodeContext ctx =
				new DwarfDecodeContext(program, valueAddress, region.getRangeStart());
			lpStartPointerValue = container.decodeLong(ctx, lpStartEncoding);
			if (lpStartPointerValue == null) {
				throw new IOException("Unable to decode LSDA LPStart pointer at " + valueAddress);
			}
			lpStartAddr = makeAddress(program, lpStartPointerValue.asLong());
			reader.setPointerIndex(reader.getPointerIndex() + lpStartPointerValue.valueLength());
		}

		ttypeEncoding = reader.readNextUnsignedByte();

		DwarfEHDecoder typeDecoder = DwarfDecoderFactory.getDecoder(ttypeEncoding);
		if (typeDecoder.getDataFormat() != DwarfEHDataDecodeFormat.DW_EH_PE_omit) {
			int ttypeOffsetFieldIndex = reader.getPointerIndex();
			ttypeOffsetInfo = reader.readNext(LEB128Info::unsigned);
			ttypeOffset = ttypeOffsetInfo.asLong() + ttypeOffsetFieldIndex +
				ttypeOffsetInfo.getLength() - 1;
		}

		int callSiteTableStart = reader.getPointerIndex();
		callSiteTableEncoding = (byte) reader.readNextUnsignedByte();
		callSiteTableLengthInfo = reader.readNext(LEB128Info::unsigned);
		callSiteTableLength = (int) callSiteTableLengthInfo.asLong();

		headerSize = reader.getPointerIndex();
		callSiteTableHeaderSize = reader.getPointerIndex() - callSiteTableStart;
		Address extent = address.add(reader.getPointerIndex() +
			getCallSiteTableLength() - 1L);
		if (ttypeEncoding != OMITTED_ENCODING_TYPE) {
			ttypeAddr = address.add(ttypeOffset);
			extent = ttypeAddr;
		}
		tableBounds = new AddressRangeImpl(address, extent);
		nextAddress = address.add(reader.getPointerIndex());
	}

	public void markup(Program program, TaskMonitor monitor) throws CodeUnitInsertionException {
		if (monitor.isCancelled() || nextAddress == null) {
			return;
		}

		Structure struct = new StructureDataType(CategoryPath.ROOT,
			"LSDA_Header_" + lpStartEncoding + "_" + ttypeEncoding + "_" +
				Byte.toUnsignedInt(callSiteTableEncoding) + "_" + lpStartPointerLength() + "_" +
				ttypeOffsetLength() + "_" + callSiteTableLengthInfo.getLength(), 0);
		struct.setPackingEnabled(true);
		struct.setExplicitPackingValue(1);

		struct.add(new DwarfEncodingModeDataType(), "lpstart_encoding", "(LSDA) LPStart Encoding");

		if (lpStartPointerValue != null) {
			struct.add(lpStartPointerValue.dataType(), lpStartPointerValue.valueLength(), "lpstart_offset",
				"(LSDA) LPStart Offset");
		}

		struct.add(new DwarfEncodingModeDataType(), "ttype_encoding", "(LSDA) TType Encoding");

		if (ttypeOffsetInfo != null) {
			struct.add(UnsignedLeb128DataType.dataType, ttypeOffsetInfo.getLength(), "ttype_offset",
				"(LSDA) TType Offset");
		}

		struct.add(new DwarfEncodingModeDataType(), "call_site_encoding", "(LSDA) Call Site Table Encoding");

		struct.add(UnsignedLeb128DataType.dataType, callSiteTableLengthInfo.getLength(), "call_site_table_length",
				"(LSDA) Call Site Table Length");

		DataUtilities.createData(program, address, struct, -1, ClearDataMode.CLEAR_ALL_CONFLICT_DATA);

		Address currentAddress = address;
		SetCommentCmd.createComment(program, currentAddress, "(LSDA) LPStart Encoding",			CommentType.EOL);

		currentAddress = currentAddress.add(1);

		if (lpStartPointerValue != null) {
			SetCommentCmd.createComment(program, currentAddress, "(LSDA) LPStart Offset",
				CommentType.EOL);
			currentAddress = currentAddress.add(lpStartPointerValue.valueLength());
		}
		SetCommentCmd.createComment(program, currentAddress, "(LSDA) TType Encoding",
			CommentType.EOL);
		currentAddress = currentAddress.add(1);
		if (ttypeOffsetInfo != null) {
			SetCommentCmd.createComment(program, currentAddress, "(LSDA) TType Offset",
				CommentType.EOL);
			currentAddress = currentAddress.add(ttypeOffsetInfo.getLength());
		}
		SetCommentCmd.createComment(program, currentAddress, "(LSDA) Call Site Table Encoding",
			CommentType.EOL);
		currentAddress = currentAddress.add(1);
		SetCommentCmd.createComment(program, currentAddress, "(LSDA) Call Site Table Length",
			CommentType.EOL);

		String tableLabel = "lsda_exception_table_" + address;
		try {
			Symbol sym = program.getSymbolTable().getPrimarySymbol(address);
			if (sym == null) {
				program.getSymbolTable().createLabel(address, tableLabel, SourceType.ANALYSIS);
			}
			else {
				sym.setName(tableLabel, SourceType.ANALYSIS);
			}
		}
		catch (InvalidInputException | DuplicateNameException e) {
			Msg.error(this, "Unable to label LSDA header at " + address, e);
		}

		SetCommentCmd commentCmd =
			new SetCommentCmd(address, CommentType.PLATE, "(LSDA) Exception Table");
		commentCmd.applyTo(program);
	}

	private static Address makeAddress(Program program, long offset) {
		AddressFactory addrFactory = program.getAddressFactory();
		AddressSpace ram = addrFactory.getDefaultAddressSpace();
		return addrFactory.getAddress(ram.getSpaceID(), offset);
	}

	private int lpStartPointerLength() {
		return lpStartPointerValue == null ? 0 : lpStartPointerValue.valueLength();
	}

	private int ttypeOffsetLength() {
		return ttypeOffsetInfo == null ? 0 : ttypeOffsetInfo.getLength();
	}

	public Address getNextAddress() {
		return nextAddress;
	}

	public AddressRange getBody() {
		return tableBounds;
	}

	public long getHeaderSize() {
		return headerSize;
	}

	public int getLPStartEncoding() {
		return lpStartEncoding;
	}

	public Address getLPStartAddress() {
		return lpStartAddr;
	}

	public boolean hasTypeTable() {
		return ttypeAddr != Address.NO_ADDRESS;
	}

	public int getTTypeEncoding() {
		return ttypeEncoding;
	}

	public int getTTypeOffset() {
		return (int) ttypeOffset;
	}

	public Address getTTypeBaseAddress() {
		return ttypeAddr;
	}

	public int getCallSiteTableEncoding() {
		return callSiteTableEncoding;
	}

	public int getCallSiteTableLength() {
		return callSiteTableLength;
	}

	public int getCallSiteTableHeaderSize() {
		return (int) callSiteTableHeaderSize;
	}
}
