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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import ghidra.app.cmd.comments.SetCommentCmd;
import ghidra.app.plugin.exceptionhandlers.gcc.*;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.DecodedValue;
import ghidra.app.plugin.exceptionhandlers.gcc.sections.FrameRecordContainer;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.MemoryByteProvider;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/**
 * Stores addresses of __type_info structures for thrown values. Used by the Unwind routines
 * to determine if a given catch block appropriately handles a given exception-of-type.
 */
public class LSDATypeTable {

	private final Address address;
	private final List<TypeEntry> entries = new ArrayList<>();
	private List<DecodedValue> typeInfoValues = new ArrayList<>(2);
	private Address limit;
	private Address alignedLimit;
	private int stride;
	private DataType encodedDataType;
	private Address nextAddress;

	public LSDATypeTable(Address address) {
		this.address = address;
	}

	/**
	 * Deserializes this reverse-ordered type table from its base address.
	 * @param limit the first address after the action table
	 */
	public void read(FrameRecordContainer container, TaskMonitor monitor, LSDAHeader header,
			Address limit) throws IOException {
		entries.clear();
		typeInfoValues.clear();
		if (address == null || limit == null || monitor.isCancelled()) {
			return;
		}

		Program program = container.getProgram();
		monitor.setMessage("Creating LSDA Type Table");
		DwarfEHDecoder decoder = DwarfDecoderFactory.getDecoder(header.getTTypeEncoding());
		encodedDataType = decoder.getDataType(program);
		stride = decoder.getDecodeSize(program);
		if (stride <= 0) {
			throw new IOException("Invalid LSDA type table entry size: " + stride);
		}
		this.limit = limit;
		alignedLimit = align4(limit);

		List<Address> slotAddresses = new ArrayList<>();
		Address currentAddress = address.subtract(stride - 1);
		while (currentAddress.compareTo(alignedLimit) >= 0) {
			slotAddresses.add(currentAddress);
			currentAddress = currentAddress.subtract(stride);
		}
		Collections.reverse(slotAddresses);

		Address readerAddress = slotAddresses.isEmpty() ? address : slotAddresses.get(0);
		BinaryReader reader = new BinaryReader(
			new MemoryByteProvider(program.getMemory(), readerAddress),
			!program.getMemory().isBigEndian());
		for (Address slotAddress : slotAddresses) {
			int slotPointer = (int) slotAddress.subtract(readerAddress);
			reader.setPointerIndex(slotPointer);
			TypeEntry entry = new TypeEntry(slotAddress);
			try {
				entry.decodedValue = container.decodeAddress(slotAddress,
					header.getTTypeEncoding());
				if (entry.decodedValue == null) {
					entry.unresolved = true;
				}
				else {
					typeInfoValues.add(entry.decodedValue);
					reader.setPointerIndex(reader.getPointerIndex() +
						entry.decodedValue.valueLength());
				}
			}
			catch (AddressOutOfBoundsException e) {
				entry.unresolved = true;
			}
			if (entry.unresolved) {
				reader.setPointerIndex(reader.getPointerIndex() + stride);
			}
			entries.add(entry);
		}
		Collections.reverse(entries);
		Collections.reverse(typeInfoValues);
		nextAddress = address.add(1);
	}

	public void markup(Program program, TaskMonitor monitor) throws CodeUnitInsertionException {
		if (monitor.isCancelled() || alignedLimit == null) {
			return;
		}

		if (!alignedLimit.equals(limit)) {
			int padLength = (int) alignedLimit.subtract(limit);
			if (padLength > 0) {
				DataUtilities.createData(program, limit,
					new ArrayDataType(new ByteDataType(), padLength, 1), -1,
					ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
				SetCommentCmd.createComment(program, limit, " -- alignment pad",
					CommentType.EOL);
			}
		}

		if (!entries.isEmpty()) {
			List<TypeEntry> ascendingEntries = new ArrayList<>(entries);
			Collections.reverse(ascendingEntries);
			Structure struct = new StructureDataType(CategoryPath.ROOT,
				"LSDA_Type_Table_" + headerEncodingSuffix(), 0);
			struct.setPackingEnabled(true);
			struct.setExplicitPackingValue(1);
			for (int i = 0; i < ascendingEntries.size(); i++) {
				TypeEntry entry = ascendingEntries.get(i);
				DataType dataType = entry.decodedValue == null
						? encodedDataType
						: entry.decodedValue.dataType();
				int length = entry.decodedValue == null
						? stride
						: entry.decodedValue.valueLength();
				struct.add(dataType, length, "type_reference_" + i, "Type Reference");
			}
			Address tableStart = ascendingEntries.get(0).address;
			DataUtilities.createData(program, tableStart, struct, -1,
				ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
		}

		for (TypeEntry entry : entries) {
			if (entry.unresolved) {
				SetCommentCmd commentCmd =
					new SetCommentCmd(entry.address, CommentType.EOL, "Unable to resolve pointer");
				commentCmd.applyTo(program);
				continue;
			}
			SetCommentCmd.createComment(program, entry.address, "Type Reference", CommentType.EOL);
			Address typeInfoAddress = entry.decodedValue.asAddress();
			if (typeInfoAddress.getOffset() != 0) {
				program.getReferenceManager().addMemoryReference(entry.address,
					typeInfoAddress, RefType.DATA, SourceType.ANALYSIS, 0);
			}
		}

		SetCommentCmd commentCmd =
			new SetCommentCmd(alignedLimit, CommentType.PLATE, "(LSDA) Type Table");
		commentCmd.applyTo(program);
	}

	private Address align4(Address addr) {
		int incr = 4 - ((int) addr.getOffset() & 0x3);
		return incr == 4 ? addr : addr.add(incr);
	}

	private String headerEncodingSuffix() {
		return encodedDataType.getName().replaceAll("[^A-Za-z0-9_]", "_") + "_" + entries.size();
	}

	public Address getTypeInfoAddress(int index) {
		if (index <= 0 || index > typeInfoValues.size()) {
			return Address.NO_ADDRESS;
		}
		return typeInfoValues.get(index - 1).asAddress();
	}

	public Address getNextAddress() {
		return nextAddress;
	}

	private static class TypeEntry {
		private final Address address;
		private DecodedValue decodedValue;
		private boolean unresolved;

		TypeEntry(Address address) {
			this.address = address;
		}
	}
}
