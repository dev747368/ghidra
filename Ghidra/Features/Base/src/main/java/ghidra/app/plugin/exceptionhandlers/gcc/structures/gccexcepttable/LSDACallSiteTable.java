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
import ghidra.app.plugin.exceptionhandlers.gcc.*;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.FrameRecordContainer;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Defines the specific program regions that may throw an exception within the
 * context of the LSDA.
 */
public class LSDACallSiteTable {

	private final Address address;
	private AddressRange bounds;
	private Address nextAddress;
	private List<LSDACallSiteRecord> records = new ArrayList<>();

	public LSDACallSiteTable(Address address) {
		this.address = address;
	}

	/**
	 * Deserializes this call site table from its starting address.
	 * @throws MemoryAccessException if memory couldn't be accessed for the call site table
	 * @throws IOException if a required encoded value cannot be decoded
	 */
	public void read(FrameRecordContainer container, TaskMonitor monitor, RegionDescriptor region,
			LSDAHeader header) throws MemoryAccessException, IOException {
		records.clear();
		if (address == null || monitor.isCancelled()) {
			return;
		}
		if (header.getCallSiteTableLength() <= 0) {
			nextAddress = address;
			return;
		}
		monitor.setMessage("Creating GCC LSDA Call Site Table");

		Address limit = address.add(header.getCallSiteTableLength() - 1);
		Address currentAddress = address;
		long remain = limit.subtract(currentAddress);
		do {
			LSDACallSiteRecord rec = new LSDACallSiteRecord(currentAddress);
			rec.read(container, monitor, header);
			if (monitor.isCancelled() || rec.getNextAddress() == null) {
				nextAddress = currentAddress;
				return;
			}
			verifyCallSiteRecord(rec, region);
			records.add(rec);
			currentAddress = rec.getNextAddress();
			remain = limit.subtract(currentAddress);
		}
		while (remain > 0);

		bounds = new AddressRangeImpl(address,
			address.add(header.getCallSiteTableLength()));
		nextAddress = currentAddress;
	}

	public void markup(Program program) throws CodeUnitInsertionException {
		if (records.isEmpty()) {
			return;
		}
		SetCommentCmd commentCmd =
			new SetCommentCmd(address, CommentType.PLATE, "(LSDA) Call Site Table");
		commentCmd.applyTo(program);
		for (LSDACallSiteRecord record : records) {
			record.markup(program);
		}
	}

	Address getTableEndAddress() {
		return bounds.getMaxAddress();
	}

	Address getNextAddress() {
		return nextAddress;
	}

	public List<LSDACallSiteRecord> getCallSiteRecords() {
		return Collections.unmodifiableList(records);
	}

	private static boolean contains(AddressRange container, AddressRange child) {
		return container.getMinAddress().compareTo(child.getMinAddress()) <= 0 &&
			container.getMaxAddress().compareTo(child.getMaxAddress()) >= 0;
	}

	private void verifyCallSiteRecord(LSDACallSiteRecord rec, RegionDescriptor region) {
		AddressRange body = region.getRange();
		boolean containsCallSite = contains(body, rec.getCallSite());
		boolean containsLandingPad = body.contains(rec.getLandingPad());
		if (containsCallSite && containsLandingPad) {
			return;
		}
		if (!containsCallSite) {
			Msg.error(this, "Function body does not fully contain the call site area");
		}
		if (!containsLandingPad) {
			Msg.error(this, "Function body does not contain the landing pad");
		}
	}
}
