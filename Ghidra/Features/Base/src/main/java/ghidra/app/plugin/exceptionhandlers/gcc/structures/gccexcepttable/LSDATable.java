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
import ghidra.app.plugin.exceptionhandlers.gcc.RegionDescriptor;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.FrameRecordContainer;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/**
 * The Language Specific Data Area (LSDA) serves as a reference to the runtime for how to
 * respond to an exception. Each function that handles an exception (that is, has a 'catch'
 * block) has an LSDA, and each exception-prone fragment has a record within the LSDA.
 * <p>
 * Unwind uses the personality function and the LSDA -- the return value tells Unwind whether
 * the function can handle the exception or not.
 * <p>
 * The structures modeled here are described in detail in the C++ ABI.
 */
public class LSDATable {

	private final Address address;
	private LSDAHeader header;
	private LSDACallSiteTable callSiteTable;
	private LSDAActionTable actionTable;
	private LSDATypeTable typeTable;

	public LSDATable(Address address) {
		this.address = address;
	}

	/**
	 * Deserializes the header, call site table, action table, and type table.
	 * @param region the region of the program associated with this table
	 * @throws MemoryAccessException if memory couldn't be accessed for the LSDA table
	 * @throws IOException if a required DWARF-encoded value cannot be decoded
	 */
	public void read(FrameRecordContainer container, TaskMonitor monitor, RegionDescriptor region)
			throws MemoryAccessException, IOException {
		header = null;
		callSiteTable = null;
		actionTable = null;
		typeTable = null;
		if (address == null || monitor.isCancelled()) {
			return;
		}

		region.setLSDATable(this);
		header = new LSDAHeader(address);
		header.read(container, monitor, region);
		if (header.getNextAddress() == null) {
			return;
		}

		callSiteTable = new LSDACallSiteTable(header.getNextAddress());
		callSiteTable.read(container, monitor, region, header);

		Address nextAddress = callSiteTable.getNextAddress();
		if (nextAddress == null) {
			return;
		}

		int maxActionOffset = 0;
		boolean hasActions = false;
		for (LSDACallSiteRecord record : callSiteTable.getCallSiteRecords()) {
			maxActionOffset = Math.max(maxActionOffset, record.getActionOffset());
			if (record.getActionOffset() != LSDAActionRecord.NO_ACTION) {
				hasActions = true;
			}
		}

		if (hasActions) {
			actionTable = new LSDAActionTable(nextAddress);
			actionTable.read(container, monitor, nextAddress.add(maxActionOffset));
			nextAddress = actionTable.getNextAddress();
		}

		if (header.getTTypeEncoding() != LSDAHeader.OMITTED_ENCODING_TYPE) {
			Address typeTableBaseAddress = header.getTTypeBaseAddress();
			if (typeTableBaseAddress != Address.NO_ADDRESS && nextAddress != null) {
				typeTable = new LSDATypeTable(typeTableBaseAddress);
				typeTable.read(container, monitor, header, nextAddress);
			}
		}
	}

	/**
	 * Applies structures, comments, labels, and references for the deserialized LSDA.
	 * @throws CodeUnitInsertionException if a data type cannot be applied
	 */
	public void markup(Program program, TaskMonitor monitor) throws CodeUnitInsertionException {
		if (monitor.isCancelled() || header == null) {
			return;
		}
		header.markup(program, monitor);
		if (callSiteTable != null) {
			callSiteTable.markup(program);
		}
		if (actionTable != null) {
			actionTable.markup(program);
		}
		if (typeTable != null) {
			typeTable.markup(program, monitor);
		}

		SetCommentCmd commentCmd =
			new SetCommentCmd(address, CommentType.PLATE, "Language-Specific Data Area");
		commentCmd.applyTo(program);
	}

	LSDAHeader getHeader() {
		return header;
	}

	public LSDACallSiteTable getCallSiteTable() {
		return callSiteTable;
	}

	public LSDAActionTable getActionTable() {
		return actionTable;
	}

	public LSDATypeTable getTypeTable() {
		return typeTable;
	}
}
