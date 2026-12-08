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
package ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame;

import java.io.IOException;

import ghidra.app.plugin.exceptionhandlers.gcc.DwarfDecoderFactory;
import ghidra.app.plugin.exceptionhandlers.gcc.DwarfEHDecoder;
import ghidra.app.plugin.exceptionhandlers.gcc.DwarfEncodingMode;
import ghidra.app.plugin.exceptionhandlers.gcc.datatype.DwarfEncodingModeDataType;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.*;
import ghidra.app.util.bin.*;
import ghidra.app.util.bin.format.dwarf.DWARFLengthValue;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.InvalidNameException;
import ghidra.util.Msg;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;

/**
 * 
 * A Common Information Entry (CIE) holds information that is shared among many
 * Frame Description Entries (FDEs). There is at least one CIE in every
 * non-empty .debug_frame section.
 * <p>
 * The structures modeled here are described in detail in the C++ ABI.
 */
public class Cie implements FrameRecordContainer.Element {
	private Address address;

	private DWARFLengthValue lenInfo;
	private long cieId;
	private int version;
	private int strLen;
	private String augString;
	private int ptrSize;
	private int segmentSize;
	private int codeAlignFactor;

	private DwarfEncodingMode fdeEncoding;
	private DwarfEncodingMode lsdaEncoding;

	private LEB128Info codeAlignFactorInfo;
	private LEB128Info dataAlignFactorInfo;

	private LEB128Info augDataLenInfo;

	private int returnAddrRegister;
	private LEB128Info returnAddrRegInfo;

	private DecodedValue personalityFunc;

	private int initialInstructionCount;
	private byte[] initialInstructions;


	/**
	 * Creates a Common Information Entry object.
	 * 
	 * @param address addr of CIE struct
	 */
	public Cie(Address address) {
		this.address = address;
	}

	@Override
	public Address getAddress() {
		return address;
	}


	@Override
	public Address getNextAddress() {
		return lenInfo != null ? address.add(lenInfo.length() + lenInfo.lenLength()) : null;
	}

	@Override
	public void read(FrameRecordContainer container) throws IOException, MemoryAccessException {

		Program program = container.getProgram();

		BinaryReader br = new BinaryReader(new MemoryByteProvider(program.getMemory(), address),
			!program.getMemory().isBigEndian());

		lenInfo = DWARFLengthValue.read(br);

		if (lenInfo.length() == 0) {
			// end-of-list marker (typically should be caught earlier by FrameRecordContainer) 
			return;
		}

		if (lenInfo.length() < 0 || lenInfo.length() > FrameRecordContainer.MAX_SANE_ELEMENT_LEN) {
			throw new IOException(
				"CIE length too long at %s: %d".formatted(address, lenInfo.length()));
		}

		// restrict our view to just the expected range
		long expectedTotalLen = lenInfo.lenLength() + lenInfo.length();
		br = new BinaryReader(new MemoryByteProvider(program.getMemory(), address,
			address.add(expectedTotalLen)), !program.getMemory().isBigEndian());
		br.setPointerIndex(lenInfo.lenLength());

		boolean isInDebugFrame = container.isDwarfDebugFrame();

		cieId =
			isInDebugFrame ? br.readNextUnsignedValue(lenInfo.intSize()) : br.readNextUnsignedInt();
		long expectedId = isInDebugFrame
				? FrameRecordContainer.getDwarfFFs(lenInfo)  // DWARF == -1
				: 0; // eh_frame == 0
		if (cieId != expectedId) {
			throw new IOException("Bad CIE Id: %#x at %s".formatted(cieId, address));
		}

		version = br.readNextUnsignedByte();
		long strStart = br.getPointerIndex();
		augString = br.readNextUtf8String();
		strLen = (int) (br.getPointerIndex() - strStart);

		if (version >= 4) {
			ptrSize = br.readNextUnsignedByte();
			segmentSize = br.readNextUnsignedByte();
		}

		codeAlignFactorInfo = br.readNext(LEB128Info::unsigned);
		dataAlignFactorInfo = br.readNext(LEB128Info::signed);

		if (version == 1) {
			returnAddrRegister = br.readNextUnsignedByte();
		}
		else {
			returnAddrRegInfo = br.readNext(LEB128Info::unsigned);
		}

		if (!isInDebugFrame && isValidAugmentationString()) {
			augDataLenInfo = br.readNext(LEB128Info::unsigned);

			int augDataLen = augDataLenInfo.asUInt32();
			long augDataStart = br.getPointerIndex();
			long augDataEnd = augDataStart + augDataLen;
			//byte[] augDataBytes = br.readNextByteArray(augDataLen);

			for (int idx = 1 /* skip 'z' */; idx < augString.length() &&
				br.getPointerIndex() < augDataEnd; idx++) {

				char ch = augString.charAt(idx);
				//int augDataValue = Byte.toUnsignedInt(augDataBytes[augDataIndex]);

				switch (ch) {
					case 'L':
						lsdaEncoding = br.readNext(DwarfEncodingMode::read);
						break;

					case 'R':
						fdeEncoding = br.readNext(DwarfEncodingMode::read);
						break;

					case 'S':
						Msg.debug(Cie.class, "stack frame..");
						break;

					case 'P':

						DwarfEncodingMode personalityFuncEncoding = br.readNext(DwarfEncodingMode::read);
						if (br.getPointerIndex() >= augDataEnd) {
							throw new IOException();
						}
						personalityFunc = container.decodeAddress(br, address, null, personalityFuncEncoding);
						break;
				}
			}
			if (br.getPointerIndex() != augDataEnd) {
				throw new IOException(
					"Augmentation data length mismatch at %s: expected %d, got %d".formatted(address,
						augDataLen, br.getPointerIndex() - augDataStart));
			}
		}

		if (br.hasNext()) {
			initialInstructionCount = (int) (expectedTotalLen - br.getPointerIndex());
			initialInstructions = br.readNextByteArray(initialInstructionCount);
		}
	}

	@Override
	public void markup(FrameRecordContainer container, TaskMonitor monitor)
			throws CodeUnitInsertionException {
		Program program = container.getProgram();

		FrameSectionAnalyzer.labelAddress("cie", program, address);

		DataType dt = lenInfo.length() == 0
				? lenInfo.getDataType(FrameRecordContainer.GCC_CP)
				: getStructure(container);

		DataUtilities.createData(program, address, dt, -1, ClearDataMode.CLEAR_ALL_CONFLICT_DATA);

		if (lenInfo.length() == 0) {
			return;
		}

		if (personalityFunc != null) {
			program.getReferenceManager()
					.addMemoryReference(personalityFunc.valueAddress(), personalityFunc.asAddress(),
						RefType.DATA, SourceType.ANALYSIS, 0);
		}
	}

	public Structure getStructure(FrameRecordContainer container) {
		// build a suffix string that will uniquely identify the contents of this CIE struct
		// so that it won't conflict with another CIE struct that has differently sized or
		// present fields.
		String nameSuffix = "";

		Structure struct = new StructureDataType(FrameRecordContainer.GCC_CP, "CIE", 0);
		struct.setPackingEnabled(true);
		struct.setExplicitPackingValue(1);

		nameSuffix += "_len" + lenInfo.lenLength();
		struct.add(lenInfo.getDataType(struct.getCategoryPath()), "length", "(CIE) Length");

		struct.add(container.isDwarfDebugFrame()
				? AbstractIntegerDataType.getUnsignedFixedLenDataType(lenInfo.intSize())
				: UInt32TDataType.dataType,
			"cie_id", "(CIE) ID");
		struct.add(UInt8TDataType.dataType, "version", "(CIE) Version");
		struct.add(StringUTF8DataType.dataType, strLen, "augmentation",
			"(CIE) Augmentation String");

		nameSuffix += "_v" + version;
		if (version >= 4) {
			struct.add(UInt8TDataType.dataType, "pointer_size", "(CIE) Pointer Size");
			struct.add(UInt8TDataType.dataType, "segment_size", "(CIE) Segment Size");
		}

		nameSuffix += "_ca" + codeAlignFactorInfo.getLength();
		struct.add(UnsignedLeb128DataType.dataType, codeAlignFactorInfo.getLength(),
			"code_alignment", "(CIE) Code Alignment");

		nameSuffix += "_da" + dataAlignFactorInfo.getLength();
		struct.add(SignedLeb128DataType.dataType, dataAlignFactorInfo.getLength(), "data_alignment",
			"(CIE) Data Alignment");

		if (version == 1) {
			struct.add(UInt8TDataType.dataType, "return_addr_reg",
				"(CIE) Return Address Register Column");
		}
		else if (returnAddrRegInfo != null) {
			nameSuffix += "_rar" + returnAddrRegInfo.getLength();
			struct.add(UnsignedLeb128DataType.dataType, returnAddrRegInfo.getLength(),
				"return_addr_reg", "(CIE) Return Address Register Column");
		}

		if (augString != null && augString.startsWith("z")) {
			nameSuffix += "_aug" + augDataLenInfo.getLength();
			struct.add(UnsignedLeb128DataType.dataType, augDataLenInfo.getLength(),
				"augmentation_data_len", "(CIE) Augmentation Data Length");

			for (int idx = 1 /* skip 'z' */; idx < augString.length(); idx++) {
				char ch = augString.charAt(idx);
				switch (ch) {
					case 'L':
						struct.add(DwarfEncodingModeDataType.dataType, "lsda_encoding_mode",
							"(CIE Augmentation Data) LSDA Personality Function Pointer Encoding");
						break;

					case 'R':
						struct.add(DwarfEncodingModeDataType.dataType, "fde_encoding_mode",
							"(CIE Augmentation Data) FDE Encoding");
						break;

					case 'S':
						Msg.debug(Cie.class, "stack frame..");
						break;

					case 'P':
						if (personalityFunc != null) {
							nameSuffix += "_pf" + personalityFunc.valueLength();

							struct.add(DwarfEncodingModeDataType.dataType,
								"personality_function_encoding_mode",
								"(CIE Augmentation Data) LSDA Personality Function Pointer Encoding");

							struct.add(personalityFunc.dataType(), personalityFunc.valueLength(),
								"personality_function_ptr",
								"(CIE Augmentation Data) Personality Function Pointer");
						}

						break;
				}
			}
		}

		if (initialInstructionCount > 0) {
			struct.add(new ArrayDataType(UInt8TDataType.dataType, initialInstructionCount),
				"initial_instrs", "(CIE) Initial Instructions");
			nameSuffix += "_init" + initialInstructionCount;
		}

		if (augString.startsWith("z")) {
			nameSuffix += "_" + SymbolUtilities.replaceInvalidChars(augString, true);
		}

		try {
			String finalStructName = struct.getName() + nameSuffix;
			struct.setName(finalStructName);
		}
		catch (InvalidNameException | DuplicateNameException e) {
			// shouldn't happen
		}

		return struct;
	}

	public int getPointerSize(Program program) {
		return version < 4 ? program.getDefaultPointerSize() : ptrSize;
	}

	public int getVersion() {
		return version;
	}

	/**
	 * Gets the augmentation string which indicates optional fields and how to interpret them.
	 * 
	 * @return the augmentation string.
	 */
	public String getAugmentationString() {
		return augString;
	}

	public boolean isValidAugmentationString() {
		return augString != null && augString.startsWith("z");
	}

	public boolean hasLDSAAugmentation() {
		return isValidAugmentationString() && augString.indexOf('L') > 0;
	}

	/**
	 * Gets the indicator for the FDE address pointer encoding.
	 * 
	 * @return the FDE address pointer encoding.
	 */
	public DwarfEncodingMode getFDEEncoding() {
		return fdeEncoding;
	}

	/**
	 * Gets the decoder for the FDE that is associated with this CIE.
	 * 
	 * @return the decoder for the FDE
	 */
	public DwarfEHDecoder getFDEDecoder() {
		return DwarfDecoderFactory.getDecoder(getFDEEncoding());
	}

	/**
	 * Gets the indicator for the LSDA pointer encoding.
	 * 
	 * @return the LSDA pointer encoding.
	 */
	public DwarfEncodingMode getLSDAEncoding() {
		return lsdaEncoding;
	}

	/**
	 * Gets the decoder for the LSDA that is associated with this CIE.
	 * 
	 * @return the decoder for the LSDA
	 */
	public DwarfEHDecoder getLSDADecoder() {
		return DwarfDecoderFactory.getDecoder(getLSDAEncoding());
	}

	/**
	 * Gets the value of the code alignment factor for this CIE record.
	 * 
	 * @return the code alignment factor
	 */
	public int getCodeAlignment() {
		return codeAlignFactor;
	}

	/**
	 * Determines if this CIE encountered a zero length record, which indicates the end of 
	 * the frame.
	 * 
	 * @return true if we are at end of frame due to encountering a zero length record.
	 */
	public boolean isEndOfFrame() {
		return lenInfo == null || lenInfo.length() == 0;
	}

}
