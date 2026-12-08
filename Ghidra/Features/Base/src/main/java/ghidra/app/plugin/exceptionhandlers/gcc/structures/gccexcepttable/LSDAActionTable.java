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
import java.util.*;

import ghidra.app.cmd.comments.SetCommentCmd;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.FrameRecordContainer;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/**
 * Defines the follow-on behavior of how to handle an exception in the context
 * of the exceptions' C++ type.
 */
public class LSDAActionTable {

	private final Address address;
	private Address nextAddress;
	private List<LSDAActionRecord> records = new ArrayList<>();

	public LSDAActionTable(Address address) {
		this.address = address;
	}

	/**
	 * Deserializes action records through the supplied maximum action offset.
	 * @throws MemoryAccessException if memory couldn't be accessed for the action table
	 */
	public void read(FrameRecordContainer container, TaskMonitor monitor, Address maxAddress)
			throws MemoryAccessException, IOException {
		records.clear();
		if (address == null) {
			throw new IllegalArgumentException("action table address cannot be null.");
		}
		if (monitor.isCancelled()) {
			return;
		}

		monitor.setMessage("Creating LSDA Action Table");
		Address currentAddress = address;
		while (currentAddress.compareTo(maxAddress) <= 0 && !monitor.isCancelled()) {
			LSDAActionRecord record = new LSDAActionRecord(currentAddress);
			record.read(container, monitor, this);
			records.add(record);
			currentAddress = record.getNextAddress();
		}
		nextAddress = currentAddress;
	}

	public void markup(Program program) throws CodeUnitInsertionException {
		if (records.isEmpty()) {
			return;
		}
		for (LSDAActionRecord record : records) {
			record.markup(program);
		}
		SetCommentCmd commentCmd =
			new SetCommentCmd(address, CommentType.PLATE, "(LSDA) Action Table");
		commentCmd.applyTo(program);
	}

	Address getAddress() {
		return address;
	}

	Address getNextAddress() {
		return nextAddress;
	}

	public List<LSDAActionRecord> getActionRecords() {
		return Collections.unmodifiableList(records);
	}

	public LSDAActionRecord getActionRecord(int actionIndex) {
		actionIndex -= 1;
		if (actionIndex < 0) {
			return null;
		}
		return records.get(actionIndex);
	}

	public LSDAActionRecord getActionRecordAtOffset(int actionOffset) {
		int currentOffset = 0;
		for (LSDAActionRecord record : records) {
			int nextOffset = currentOffset + record.getSize();
			if (actionOffset >= currentOffset && actionOffset < nextOffset) {
				return record;
			}
			currentOffset = nextOffset;
		}
		return null;
	}
}
