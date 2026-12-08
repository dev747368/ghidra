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
package ghidra.app.plugin.exceptionhandlers.gcc.sections;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

import ghidra.app.plugin.exceptionhandlers.gcc.*;
import ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.Cie;
import ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.FrameDescriptionEntry;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.MemoryByteProvider;
import ghidra.app.util.bin.format.dwarf.DWARFLengthValue;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.NumericUtilities;
import ghidra.util.task.TaskMonitor;

public class FrameRecordContainer {
	public static final CategoryPath GCC_CP = CategoryPath.ROOT.extend("GCC_Exceptions");

	public enum RecordType {
		CIE_rec, FDE_rec, EOF_marker
	}

	public static final int MAX_SANE_ELEMENT_LEN = 16 * 1024; // w.a.g.

	public interface Element {
		/**
		 * {@return the address of this record}
		 */
		Address getAddress();

		/**
		 * {@return the next address after this record or null if at the end of the
		 * section}
		 */
		Address getNextAddress();

		void read(FrameRecordContainer container) throws MemoryAccessException, IOException;

		void markup(FrameRecordContainer container, TaskMonitor monitor)
				throws CodeUnitInsertionException, IOException;
	}

	private Program program;
	private boolean isDwarfDebugFrame;
	private MemoryBlock memBlock;
	private MemoryBlock textBlock;
	private Map<Address, Element> cachedRecords = new HashMap<>();
	private long imageBaseAdjustment;

	public FrameRecordContainer(Program program, MemoryBlock memBlock, boolean isDwarfDebugFrame) {
		this.program = program;
		this.memBlock = memBlock;
		this.isDwarfDebugFrame = isDwarfDebugFrame;
		this.imageBaseAdjustment = getImageBaseAdjustment(program);
		this.textBlock = MemBlockFinder.getBlock(program, "text");
	}

	public Element getFirst() throws IOException {
		return get(memBlock.getStart(), Element.class);
	}

	public Element getNext(Element current) throws IOException {
		Address nextAddr = current != null ? current.getNextAddress() : null;
		if (nextAddr == null || !memBlock.contains(nextAddr)) {
			return null;
		}
		return get(nextAddr, Element.class);
	}

	public <T extends Element> T get(Address address, Class<T> elementClass) throws IOException {
		Element result = cachedRecords.get(address);
		if (result == null) {
			RecordType recType = probeType(address);
			if (recType == RecordType.EOF_marker) {
				return null;
			}

			result = switch (recType) {
				case CIE_rec -> new Cie(address);
				case FDE_rec -> new FrameDescriptionEntry(address);
				case null -> null;
				default -> null;
			};
			if (result != null) {
				try {
					result.read(this);
					cachedRecords.put(address, result);
				} catch (MemoryAccessException | IOException e) {
					throw new IOException(
							"Unable to read exception structure %s @ %s".formatted(recType, address),
							e);
				}
			}
		}

		return elementClass.isInstance(result) ? elementClass.cast(result) : null;
	}

	private RecordType probeType(Address address) throws IOException {
		BinaryReader br = new BinaryReader(new MemoryByteProvider(program.getMemory(), address),
				!program.getMemory().isBigEndian());

		DWARFLengthValue lenInfo = DWARFLengthValue.read(br);

		if (lenInfo.length() == 0) {
			return RecordType.EOF_marker;
		}

		if (lenInfo.length() < 0 || lenInfo.length() > MAX_SANE_ELEMENT_LEN) {
			return null;
		}

		long val = isDwarfDebugFrame
				? br.readNextUnsignedValue(lenInfo.intSize())
				: br.readNextUnsignedInt();
		long cieFlagVal = isDwarfDebugFrame ? getDwarfFFs(lenInfo) : 0;

		return val == cieFlagVal ? RecordType.CIE_rec : RecordType.FDE_rec;
	}

	public DecodedValue decodeAddress(Address valueAddress, int encodingMode) {
		return decodeAddress(new DwarfDecodeContext(program, valueAddress), encodingMode);
	}

	/**
	 * Decodes an address using a caller-supplied context, including its relative
	 * base.
	 * 
	 * @param context      the address and relative decoding context
	 * @param encodingMode the DWARF EH encoding
	 * @return the decoded value, or null if its bytes cannot be read
	 */
	public DecodedValue decodeAddress(DwarfDecodeContext context, int encodingMode) {
		try {
			DwarfEHDecoder decoder = DwarfDecoderFactory.getDecoder(encodingMode);
			Address value = decoder.decodeAddress(context);

			DataType dataType = decoder.getDataType(program);
			int valueLength = context.getEncodedLength(); // TODO: leb128 data type decoder returns -1

			return new DecodedValue(context.getAddress(), dataType, valueLength, value);
		} catch (MemoryAccessException e) {
			return null;
		}
	}

	public DecodedValue decodeLong(Address valueAddress, int encodingMode) {
		return decodeLong(new DwarfDecodeContext(program, valueAddress), encodingMode);
	}

	/**
	 * Decodes a long using a caller-supplied context, including its relative base.
	 * 
	 * @param context      the address and relative decoding context
	 * @param encodingMode the DWARF EH encoding
	 * @return the decoded value, or null if its bytes cannot be read
	 */
	public DecodedValue decodeLong(DwarfDecodeContext context, int encodingMode) {
		try {
			DwarfEHDecoder decoder = DwarfDecoderFactory.getDecoder(encodingMode);
			long value = decoder.decode(context);

			DataType dataType = decoder.getDataType(program);
			int valueLength = context.getEncodedLength(); // TODO: leb128 data type decoder returns -1

			return new DecodedValue(context.getAddress(), dataType, valueLength, value);
		} catch (MemoryAccessException e) {
			return null;
		}
	}

	public DecodedValue decodeLong(BinaryReader reader, Address baseAddr, Address funcAddr,
			DwarfEncodingMode encodingMode) throws IOException {
		DwarfEHDataDecodeFormat format = encodingMode.format();
		DwarfEHDataApplicationMode mode = encodingMode.mode();
		DwarfEHDecoderContext context = new DwarfEHDecoderContext(program, program.getDefaultPointerSize());

		long startIndex = reader.getPointerIndex();
		Address valueAddr = baseAddr.add(startIndex);
		long val = format.read(reader, context);
		int valLength = (int) (reader.getPointerIndex() - startIndex);

		long adjustedVal = switch (mode) {
			case DW_EH_PE_pcrel -> valueAddr.add(val).getOffset();
			case DW_EH_PE_texrel -> {
				if (textBlock == null) {
					throw new IOException("No .text memory block found for DW_EH_PE_texrel decoding");
				}
				yield textBlock.getStart().add(val).getOffset();
			}
			case DW_EH_PE_datarel -> memBlock.getStart().add(val).getOffset();
			case DW_EH_PE_funcrel -> {
				if (funcAddr == null) {
					throw new IOException("No function address found for DW_EH_PE_funcrel			decoding");
				}
				yield funcAddr.add(val).getOffset();
			}
			case DW_EH_PE_aligned -> throw new IOException("DW_EH_PE_aligned decoding not supported");
			default -> val;
		};

		if (encodingMode.isIndirect()) {
			if (adjustedVal == 0 || adjustedVal == valueAddr.getOffset()) {
				// if val is 0 don't dereference a null pointer
				// if val is unchanged, don't enter a dereference-loop via ptrVal() below
				return new DecodedValue(valueAddr, format.getDataType(context), valLength, null);
			}
			BinaryReader derefReader = getReader(baseAddr.getNewAddress(adjustedVal));
			adjustedVal = derefReader.readNextUnsignedValue(context.ptrSize());
		}

		return new DecodedValue(valueAddr, format.getDataType(context), valLength,
				baseAddr.getNewAddress(adjustedVal));
	}

	public DecodedValue decodeAddress(BinaryReader reader, Address baseAddr, Address funcAddr,
			DwarfEncodingMode encodingMode) throws IOException {
		DecodedValue result = decodeLong(reader, baseAddr, funcAddr, encodingMode);
		long val = result.asLong();
		if (encodingMode.mode() == DwarfEHDataApplicationMode.DW_EH_PE_absptr &&
				program.getRelocationTable().getRelocations(result.valueAddress()).isEmpty()) {
			val += imageBaseAdjustment;
		}
		return new DecodedValue(result.valueAddress(), result.dataType(), result.valueLength(),
				baseAddr.getNewAddress(val));
	}

	public boolean isDwarfDebugFrame() {
		return isDwarfDebugFrame;
	}

	public static long getDwarfFFs(DWARFLengthValue lenInfo) {
		return lenInfo.intSize() == 4 ? NumericUtilities.MAX_UNSIGNED_INT32_AS_LONG : -1;
	}

	public Program getProgram() {
		return program;
	}

	public BinaryReader getReader(Address address) {
		return new BinaryReader(new MemoryByteProvider(program.getMemory(), address),
				!program.getMemory().isBigEndian());
	}

	private static long getImageBaseAdjustment(Program program) {
		Long originalImageBase = ElfLoader.getElfOriginalImageBase(program);
		if (originalImageBase != null) {
			return program.getImageBase().getOffset() - originalImageBase;
		}
		return 0;
	}

}
