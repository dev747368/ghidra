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
import ghidra.app.plugin.exceptionhandlers.gcc.sections.FrameRecordContainer;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.LEB128Info;
import ghidra.app.util.bin.MemoryByteProvider;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/**
 * A record that associates the type info with a catch action.
 */
public class LSDAActionRecord {

	public static final long NO_ACTION = 0;

	private final Address address;
	private LSDAActionTable lsdaActionTable;

	private LEB128Info typeFilterInfo;
	private LEB128Info nextActionInfo;
	private Address nextActionAddress;
	private Address nextAddress;

	public LSDAActionRecord(Address address) {
		this.address = address;
	}

	public void read(FrameRecordContainer container, TaskMonitor monitor,
			LSDAActionTable lsdaActionTable)
			throws MemoryAccessException, IOException {
		if (monitor.isCancelled()) {
			return;
		}
		this.lsdaActionTable = lsdaActionTable;
		Program program = container.getProgram();
		BinaryReader reader = new BinaryReader(
			new MemoryByteProvider(program.getMemory(), address),
			!program.getMemory().isBigEndian());

		typeFilterInfo = reader.readNext(LEB128Info::signed);

		Address nextActionField = address.add(reader.getPointerIndex());
		nextActionInfo = reader.readNext(LEB128Info::signed);

		nextActionAddress = nextActionInfo.asLong() == 0
				? Address.NO_ADDRESS
				: nextActionField.add((int) nextActionInfo.asLong());
		nextAddress = address.add(reader.getPointerIndex());
	}

	public void markup(Program program) throws CodeUnitInsertionException {
		Structure struct = new StructureDataType(CategoryPath.ROOT,
			"LSDA_Action_Record_" + typeFilterInfo.getLength() + "_" +
				nextActionInfo.getLength(), 0);
		struct.setPackingEnabled(true);
		struct.setExplicitPackingValue(1);
		struct.add(SignedLeb128DataType.dataType, typeFilterInfo.getLength(), "type_filter",
			"(LSDA Action Table) Type Filter");
		struct.add(SignedLeb128DataType.dataType, nextActionInfo.getLength(), "next_action",
			"(LSDA Action Table) Next-Action Reference");
		DataUtilities.createData(program, address, struct, -1, ClearDataMode.CLEAR_ALL_CONFLICT_DATA);

		SetCommentCmd.createComment(program, address, "(LSDA Action Table) Type Filter",
			CommentType.EOL);
		SetCommentCmd.createComment(program, address.add(typeFilterInfo.getLength()),
			"(LSDA Action Table) Next-Action Reference", CommentType.EOL);
		SetCommentCmd commentCmd =
			new SetCommentCmd(address, CommentType.PLATE, "(LSDA) Action Record");
		commentCmd.applyTo(program);
	}

	public int getActionTypeFilter() {
		return (int) typeFilterInfo.asLong();
	}

	public Address getNextActionAddress() {
		return nextActionAddress;
	}

	public Address getNextAddress() {
		return nextAddress;
	}

	public Address getAddress() {
		return address;
	}

	public LSDAActionRecord getNextAction() {
		Address recAddr = getNextActionAddress();
		if (lsdaActionTable.getAddress().equals(recAddr) || recAddr == Address.NO_ADDRESS) {
			return null;
		}

		for (LSDAActionRecord rec : lsdaActionTable.getActionRecords()) {
			if (rec.getAddress().equals(recAddr)) {
				return rec;
			}
		}
		throw new IllegalArgumentException("Invalid action table record address");
	}

	public int getSize() {
		return typeFilterInfo.getLength() + nextActionInfo.getLength();
	}
}
