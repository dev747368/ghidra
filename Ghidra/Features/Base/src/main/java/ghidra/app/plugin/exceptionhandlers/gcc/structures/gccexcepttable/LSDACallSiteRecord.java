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
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/**
 * Defines the bounds of a try-catch region.
 */
public class LSDACallSiteRecord {

	private final Address address;

	private DecodedValue callSitePosition;
	private DecodedValue callSiteLength;
	private DecodedValue landingPadOffset;
	private LEB128Info actionOffsetInfo;

	private AddressRange callSiteRange;
	private Address landingPadAddr;
	private Address nextAddress;

	public LSDACallSiteRecord(Address address) {
		this.address = address;
	}

	public void read(FrameRecordContainer container, TaskMonitor monitor, LSDAHeader header)
			throws MemoryAccessException, IOException {
		if (monitor.isCancelled()) {
			return;
		}

		Program program = container.getProgram();
		int encoding = header.getCallSiteTableEncoding();
		BinaryReader reader = new BinaryReader(
			new MemoryByteProvider(program.getMemory(), address),
			!program.getMemory().isBigEndian());
		Address currentAddress = address.add(reader.getPointerIndex());
		callSitePosition = requireDecodedValue(container.decodeLong(currentAddress, encoding),
			"call-site position", currentAddress);
		reader.setPointerIndex(reader.getPointerIndex() + callSitePosition.valueLength());

		currentAddress = address.add(reader.getPointerIndex());
		callSiteLength = requireDecodedValue(container.decodeLong(currentAddress, encoding),
			"call-site length", currentAddress);
		reader.setPointerIndex(reader.getPointerIndex() + callSiteLength.valueLength());

		currentAddress = address.add(reader.getPointerIndex());
		landingPadOffset = requireDecodedValue(container.decodeLong(currentAddress, encoding),
			"landing-pad offset", currentAddress);
		reader.setPointerIndex(reader.getPointerIndex() + landingPadOffset.valueLength());

		actionOffsetInfo = reader.readNext(LEB128Info::unsigned);
		nextAddress = address.add(reader.getPointerIndex());

		Address lpStart = header.getLPStartAddress();
		Address callSiteBaseAddr = lpStart.add(callSitePosition.asLong());
		Address callSiteExtentAddr = callSiteBaseAddr.add(callSiteLength.asLong() - 1);
		callSiteRange = new AddressRangeImpl(callSiteBaseAddr, callSiteExtentAddr);
		landingPadAddr = lpStart.add(landingPadOffset.asLong());
	}

	public void markup(Program program) throws CodeUnitInsertionException {
		Structure struct = new StructureDataType(CategoryPath.ROOT,
			"LSDA_Call_Site_Record_" + callSitePosition.valueLength() + "_" +
				callSiteLength.valueLength() + "_" + landingPadOffset.valueLength() + "_" +
				actionOffsetInfo.getLength() + "_" + typeName(callSitePosition.dataType()) + "_" +
				typeName(callSiteLength.dataType()) + "_" + typeName(landingPadOffset.dataType()),
			0);
		struct.setPackingEnabled(true);
		struct.setExplicitPackingValue(1);
		struct.add(callSitePosition.dataType(), callSitePosition.valueLength(),
			"call_site_position", "(LSDA Call Site) IP Offset");
		struct.add(callSiteLength.dataType(), callSiteLength.valueLength(),
			"call_site_length", "(LSDA Call Site) IP Range Length");
		struct.add(landingPadOffset.dataType(), landingPadOffset.valueLength(),
			"landing_pad", "(LSDA Call Site) Landing Pad Address");
		struct.add(UnsignedLeb128DataType.dataType, actionOffsetInfo.getLength(), "action",
			getActionOffset() == 0
					? "(LSDA Call Site) Action Table Offset (No action -- cleanup)"
					: "(LSDA Call Site) Action Table Offset");
		DataUtilities.createData(program, address, struct, -1, ClearDataMode.CLEAR_ALL_CONFLICT_DATA);

		SetCommentCmd commentCmd =
			new SetCommentCmd(address, CommentType.PLATE, "(LSDA) Call Site Record");
		commentCmd.applyTo(program);

		SetCommentCmd.createComment(program, address, "(LSDA Call Site) IP Offset",
			CommentType.EOL);
		SetCommentCmd.createComment(program, address.add(callSitePosition.valueLength()),
			"(LSDA Call Site) IP Range Length", CommentType.EOL);
		Address callSiteDataAddr = callSitePosition.valueAddress();
		Address landingPadFieldAddr = landingPadOffset.valueAddress();
		SetCommentCmd.createComment(program, landingPadFieldAddr,
			"(LSDA Call Site) Landing Pad Address", CommentType.EOL);
		String actionComment = getActionOffset() == 0
				? "(LSDA Call Site) Action Table Offset (No action -- cleanup)"
				: "(LSDA Call Site) Action Table Offset";
		SetCommentCmd.createComment(program,
			landingPadFieldAddr.add(landingPadOffset.valueLength()),
			actionComment, CommentType.EOL);
		if (program.getMemory().contains(callSiteRange.getMinAddress())) {
			program.getReferenceManager().addMemoryReference(callSiteDataAddr,
				callSiteRange.getMinAddress(), RefType.DATA, SourceType.ANALYSIS, 0);
		}

		if (program.getMemory().contains(landingPadAddr)) {
			program.getReferenceManager().addMemoryReference(landingPadFieldAddr, landingPadAddr,
				RefType.DATA, SourceType.ANALYSIS, 0);
		}
	}

	private static String typeName(DataType dataType) {
		return dataType.getName().replaceAll("[^A-Za-z0-9_]", "_");
	}

	private static DecodedValue requireDecodedValue(DecodedValue value, String field,
			Address valueAddress) throws IOException {
		if (value == null) {
			throw new IOException("Unable to decode LSDA " + field + " at " + valueAddress);
		}
		return value;
	}

	Address getNextAddress() {
		return nextAddress;
	}

	public AddressRange getCallSite() {
		return callSiteRange;
	}

	public Address getLandingPad() {
		return landingPadAddr;
	}

	public long getLandingPadOffset() {
		return landingPadOffset.asLong();
	}

	public int getActionOffset() {
		return (int) actionOffsetInfo.asLong();
	}
}
