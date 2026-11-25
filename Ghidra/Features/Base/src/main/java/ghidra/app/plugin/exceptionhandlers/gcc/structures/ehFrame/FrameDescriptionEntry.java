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

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.exceptionhandlers.gcc.RegionDescriptor;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.*;
import ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDATable;
import ghidra.app.util.bin.*;
import ghidra.app.util.bin.format.dwarf.DWARFLengthValue;
import ghidra.app.util.bin.format.dwarf.DWARFUtil;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.InvalidNameException;
import ghidra.util.Msg;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * A Frame Description Entry (FDE) describes the 
 * stack call frame, in particular, how to restore
 * registers.
 * <p>
 * Taken from binutils-2.14.90.0.4/bfd/elf-bfd.h
 * <pre>
 * struct eh_cie_fde { 
 * 		unsigned int offset; 
 * 		unsigned int size; 
 * 		asection *sec;
 * 		unsigned int new_offset; 
 * 		unsigned char fde_encoding; 
 * 		unsigned char *lsda_encoding; 
 * 		unsigned char lsda_offset; 
 * 		unsigned char cie : 1; 
 * 		unsigned char removed : 1; 
 * 		unsigned char make_relative : 1; 
 * 		unsigned char make_lsda_relative : 1; 
 * 		unsigned char per_encoding_relative : 1; 
 * };
 * </pre>
 * <pre>
 * ACTUAL: struct eh_cie_fde { 
 * 		dword fde.length 
 * 		dword fde.ciePointer (Offset to this FDEs CIE) 
 * 		dword fde.pcBegin 
 * 		dword fde.pcRange 
 * 		dword fde.augmentationLength 
 * 		dword fde.augmentationData 
 * 		dword Call Frame Instructions dword 
 * 		!!! NO IDEA !!! 
 * }
 * </pre>
 */
public class FrameDescriptionEntry implements FrameRecordContainer.Element {

	private Address address;

	private Cie cie;

	private DWARFLengthValue lenInfo;
	private DecodedValue cieAddrVal;

	private DecodedValue pcBeginVal;
	private DecodedValue pcRangeVal;
	private Address pcEndAddr = Address.NO_ADDRESS;

	private LEB128Info augDataLen;
	private DecodedValue lsdaPtr;
	private int initialInstructionCount;
	private RegionDescriptor region;
	private DecodedValue augDataExPtr;

	/**
	 * Constructor for a Frame Descriptor Entry.
	 * 
	 * @param address  address of FDE struct
	 */
	public FrameDescriptionEntry(Address address) {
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
	public void read(FrameRecordContainer container) throws MemoryAccessException, IOException {

		Program program = container.getProgram();
		boolean isDebugFrame = container.isDwarfDebugFrame();

		MemoryBlock ehblock = program.getMemory().getBlock(address);
		RegionDescriptor newRegion = new RegionDescriptor(ehblock);

		BinaryReader br = new BinaryReader(new MemoryByteProvider(program.getMemory(), address),
			!program.getMemory().isBigEndian());

		lenInfo = DWARFLengthValue.read(br);
		if (lenInfo.length() < 0 || lenInfo.length() > FrameRecordContainer.MAX_SANE_ELEMENT_LEN) {
			throw new IOException(
				"FDE length too long: %d at %s".formatted(lenInfo.length(), address));
		}

		// end-of-list marker (typically should be caught earlier by FrameRecordContainer) 
		if (lenInfo.length() == 0) {
			return;
		}

		int expectedLen = (int) (lenInfo.length() + lenInfo.lenLength());

		// restrict our view to just the expected range
		br = new BinaryReader(
			new MemoryByteProvider(program.getMemory(), address, address.add(expectedLen)),
			!program.getMemory().isBigEndian());
		br.setPointerIndex(lenInfo.lenLength());

		Address ciePtrAddr = address.add(br.getPointerIndex());
		long rawCieLoc =
			isDebugFrame ? br.readNextUnsignedValue(lenInfo.intSize()) : br.readNextUnsignedInt();
		long badCieLocVal = isDebugFrame ? FrameRecordContainer.getDwarfFFs(lenInfo) : 0;
		if (rawCieLoc == badCieLocVal) {
			throw new IOException(
				"Bad CIE reference pointer %#x for FDE at %s".formatted(rawCieLoc, address));
		}
		Address cieAddr = isDebugFrame
				? address.getNewAddress(rawCieLoc)
				: ciePtrAddr.subtract(rawCieLoc);

		cieAddrVal = new DecodedValue(ciePtrAddr,
			container.isDwarfDebugFrame()
					? AbstractIntegerDataType.getUnsignedFixedLenDataType(lenInfo.intSize())
					: UInt32TDataType.dataType,
			container.isDwarfDebugFrame() ? lenInfo.intSize() : 4/*sizeof(int32)*/, cieAddr);

		cie = container.get(cieAddr, Cie.class);
		if (cie == null) {
			throw new IOException(
				"Unable to retrive CIE %s from FDE at %s".formatted(cieAddr, address));
		}

		pcBeginVal =
			container.decodeAddress(address.add(br.getPointerIndex()), cie.getFDEEncoding());
		br.setPointerIndex(br.getPointerIndex() + pcBeginVal.valueLength());
		// if pcBeginAddr == 0 or 0xffffff... == tombstoned record(??)

		Address pcRangeValAddr = address.add(br.getPointerIndex());
		if (isDebugFrame) {
			int ptrSize = cie.getPointerSize(program);
			// hand make a DecodeValue instance to simplify later logic 
			pcRangeVal =
				new DecodedValue(pcRangeValAddr,
					AbstractIntegerDataType.getUnsignedFixedLenDataType(ptrSize),
					ptrSize, br.readNextUnsignedValue(ptrSize));
		}
		else {
			pcRangeVal = container.decodeLong(pcRangeValAddr, cie.getFDEEncoding());
			// TODO: force FDE Decoder instance to unsigned even if 'R' dwencmode is signed????
			br.skip(pcRangeVal.valueLength());
		}
		// ifpcRange == 0, tombstoned record

		pcEndAddr = pcRangeVal.asLong() > 0
				? pcBeginVal.asAddress().add(pcRangeVal.asLong() - 1)
				: pcBeginVal.asAddress();

		AddressRange addrRange = new AddressRangeImpl(pcBeginVal.asAddress(), pcEndAddr);
		newRegion.setIPRange(addrRange);

		if ((!isDebugFrame || cie.getVersion() >= 4) && cie.isValidAugmentationString()) {

			augDataLen = br.readNext(LEB128Info::unsigned);

			if (!br.hasNext(augDataLen.asUInt32())) {
				throw new IOException();
			}

			if (augDataLen.asLong() > 0) {
				Address augDataAddr = address.add(br.getPointerIndex());
				DecodedValue augPtrValue =
					container.decodeAddress(augDataAddr, cie.getLSDAEncoding());

				if (cie.hasLDSAAugmentation()) {
					lsdaPtr = augPtrValue;
					newRegion.setLSDAAddress(lsdaPtr.asAddress());
				}
				else if (program.getMemory().contains(augPtrValue.asAddress())) {
					augDataExPtr = augPtrValue;
				}
			}

			//byte[] augData = br.readNextByteArray(augDataLen.asUInt32());
			br.setPointerIndex(br.getPointerIndex() + augDataLen.asLong());
		}
		if (br.hasNext()) {
			initialInstructionCount = (int) (expectedLen - br.getPointerIndex());
			//byte[] initialInstructions = br.readNextByteArray(initialInstructionCount);
		}

		newRegion.setFrameDescriptorEntry(this);
		region = newRegion;
	}

	public RegionDescriptor getRegion() {
		return region;
	}

	@Override
	public void markup(FrameRecordContainer container, TaskMonitor monitor)
			throws CodeUnitInsertionException, IOException {
		Program program = container.getProgram();
		SymbolTable symTable = program.getSymbolTable();
		ReferenceManager refMgr = program.getReferenceManager();

		DataType dt = lenInfo.length() == 0
				? lenInfo.getDataType(FrameRecordContainer.GCC_CP)
				: getStructure(container);
		DataUtilities.createData(program, address, dt, -1, ClearDataMode.CLEAR_ALL_CONFLICT_DATA);

		if (isEndOfFrame()) {
			DWARFUtil.appendComment(program, address, CommentType.EOL, "", "End of Frame", "\n");
			return;
		}

		FrameSectionAnalyzer.labelAddress("fde", program, address);

		try {
			/* pcBeginAddr is not necessarily a function start, but it is code */
			/* schedule disassembly if there is not already a function defined there */
			if (program.getMemory().getExecuteSet().contains(pcBeginVal.asAddress()) &&
				program.getListing().getFunctionContaining(pcBeginVal.asAddress()) == null) {
				AutoAnalysisManager analysisMgr = AutoAnalysisManager.getAnalysisManager(program);
				analysisMgr.disassemble(new AddressSet(pcBeginVal.asAddress()));
			}
		}
		catch (AddressOutOfBoundsException e) {
			throw new IOException("Error disassembling function containing exception range: %s + %d"
					.formatted(pcBeginVal.asAddress(), pcRangeVal.asLong()),
				e);
		}

		refMgr.addMemoryReference(cieAddrVal.valueAddress(), cieAddrVal.asAddress(), RefType.DATA,
			SourceType.ANALYSIS, 0);

		if (pcBeginVal.asAddress().getOffset() != 0x0) {
			refMgr.addMemoryReference(pcBeginVal.valueAddress(), pcBeginVal.asAddress(),
				RefType.DATA, SourceType.ANALYSIS, 0);
		}

		if (lsdaPtr != null) {
			refMgr.addMemoryReference(lsdaPtr.valueAddress(), lsdaPtr.asAddress(), RefType.DATA,
				SourceType.ANALYSIS, 0);
			if (!program.getMemory().getAllInitializedAddressSet().contains(lsdaPtr.asAddress())) {

				String errorMessage =
					"Can't create LSDA data @ %s. The address is not in the program's initialized memory!  CIE @ %s, FDE @ %s"
							.formatted(lsdaPtr.asAddress(), cie.getAddress(), address);

				// Log error.
				Msg.error(this, errorMessage);

				// Add error bookmark.
				BookmarkManager bookmarkManager = program.getBookmarkManager();
				bookmarkManager.setBookmark(lsdaPtr.valueAddress(), BookmarkType.ERROR,
					"Exception Handling Data", errorMessage);
			}
			else {
				try {
					LSDATable table = new LSDATable(monitor, program);
					table.create(lsdaPtr.asAddress(), region);
				}
				catch (Exception e) {
					Msg.error(this,
						"Error creating LSDA @ " + lsdaPtr.asAddress() + "  " + e.getMessage(), e);
				}
			}
		}

		if (augDataExPtr != null) {
			refMgr.addMemoryReference(augDataExPtr.valueAddress(), augDataExPtr.asAddress(),
				RefType.DATA, SourceType.ANALYSIS, 0);

			try {
				String label = "eh_augmentation_" + pcBeginVal.asAddress() + ".." + pcEndAddr +
					"_" + augDataExPtr.asAddress();

				symTable.createLabel(augDataExPtr.asAddress(), label, SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				// ignored
			}
		}

	}

	public Structure getStructure(FrameRecordContainer container) {
		// build a suffix string that will uniquely identify the contents of this CIE struct
		// so that it won't conflict with another CIE struct that has differently sized or
		// present fields.
		String nameSuffix = "";

		Structure struct = new StructureDataType(FrameRecordContainer.GCC_CP, "FDE", 0);
		struct.setPackingEnabled(true);
		struct.setExplicitPackingValue(1);

		struct.add(lenInfo.getDataType(struct.getCategoryPath()), "length", "(FDE) Length");
		nameSuffix += "_len" + lenInfo.lenLength();

		struct.add(cieAddrVal.dataType(), cieAddrVal.valueLength(), "cie_ptr",
			"(FDE) CIE Reference Pointer");
		struct.add(pcBeginVal.dataType(), pcBeginVal.valueLength(), "pcBegin", "(FDE) PcBegin");
		struct.add(pcRangeVal.dataType(), pcRangeVal.valueLength(), "pcRange", "(FDE) PcRange");

		if (augDataLen != null) {
			int remainingAugData = (int) augDataLen.asLong();
			struct.add(UnsignedLeb128DataType.dataType, augDataLen.getLength(),
				"augmentation_data_length", "(FDE) Augmentation Data Length");
			nameSuffix += "_auglen" + augDataLen.getLength();

			if (augDataLen.asLong() > 0) {
				nameSuffix += "_aug" + augDataLen.asLong();
				if (cie.hasLDSAAugmentation() && lsdaPtr != null) {
					struct.add(lsdaPtr.dataType(), lsdaPtr.valueLength(), "lsda_addr",
						"(FDE Augmentation Data) LSDA Data Pointer");
					remainingAugData -= lsdaPtr.valueLength();
					nameSuffix += "_lsda" + lsdaPtr.valueLength(); // TODO: won't uniqify leb128 dt's
				}
				else if (augDataExPtr != null) {
					struct.add(augDataExPtr.dataType(), augDataExPtr.valueLength(),
						"augdataex_addr", "(FDE Augmentation Data) Ex Data Pointer");
					remainingAugData -= augDataExPtr.valueLength();
					nameSuffix += "_augdataex" + augDataExPtr.valueLength(); // TODO: won't uniqify leb128 dt's
				}
			}
			if (remainingAugData > 0) {
				struct.add(new ArrayDataType(UInt8TDataType.dataType, remainingAugData),
					"augmentation_data_extra", null);
			}
		}
		if (initialInstructionCount > 0) {
			struct.add(new ArrayDataType(UInt8TDataType.dataType, initialInstructionCount),
				"initial_instructions", "(FDE) Call Frame Instructions");
			nameSuffix += "_init" + initialInstructionCount;
		}

		if (cie.isValidAugmentationString()) {
			nameSuffix +=
				"_" + SymbolUtilities.replaceInvalidChars(cie.getAugmentationString(), true);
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

	/**
	 * {@return boolean true if this record was left behind but contains no data} 
	 */
	public boolean isTombstoned() {
		return (pcBeginVal == null || pcBeginVal.asAddress().getOffset() == 0 ||
			pcBeginVal.asAddress().getOffset() == FrameRecordContainer.getDwarfFFs(lenInfo)) ||
			(pcRangeVal != null && pcRangeVal.asLong() == 0);
	}

	/**
	 * Determines if this FDE encountered a zero length record, which indicates the end of 
	 * the frame.
	 * 
	 * @return true if we are at end of frame due to encountering a zero length record.
	 */
	public boolean isEndOfFrame() {
		return lenInfo == null || lenInfo.length() == 0;
	}

	/**
	 * Gets the start address for the call frame augmentation data.
	 * 
	 * @return the address of the call frame augmentation data
	 */
	public Address getAugmentationExDataAddress() {
		return augDataExPtr != null ? augDataExPtr.asAddress() : null;
	}

}
