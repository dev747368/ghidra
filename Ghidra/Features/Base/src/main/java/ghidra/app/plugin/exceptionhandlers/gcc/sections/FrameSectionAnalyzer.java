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
import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.comments.SetCommentCmd;
import ghidra.app.plugin.exceptionhandlers.gcc.RegionDescriptor;
import ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.Cie;
import ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.FrameDescriptionEntry;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class FrameSectionAnalyzer {

	private FrameRecordContainer container;
	private MemoryBlock memBlock;

	public FrameSectionAnalyzer(Program program, MemoryBlock memBlock, boolean isDwarfDebugFrame) {
		this.container = new FrameRecordContainer(program, memBlock, isDwarfDebugFrame);
		this.memBlock = memBlock;
	}

	public List<RegionDescriptor> analyze(MessageLog log, TaskMonitor monitor)
			throws CancelledException {

		monitor.setShowProgressValue(true);
		monitor.setIndeterminate(false);
		monitor.initialize(memBlock.getSize(),
			"Analyzing %s section".formatted(memBlock.getName()));

		List<RegionDescriptor> regions = new ArrayList<>();
		int cieCount = 0;
		int fdeCount = 0;

		try {
			for (FrameRecordContainer.Element ele = container.getFirst(); ele != null; ele =
				container.getNext(ele)) {
				monitor.checkCancelled();
				monitor.setProgress(memBlock.getEnd().subtract(ele.getAddress()));

				try {
					ele.markup(container, monitor);
				}
				catch (CodeUnitInsertionException e) {
					Msg.error(this,
						"Error marking up frame record @ %s".formatted(ele.getAddress()), e);
					// keep going
				}

				if (ele instanceof FrameDescriptionEntry fde &&
					fde.getRegion() instanceof RegionDescriptor region) {
					regions.add(region);
				}

				cieCount += ele instanceof Cie ? 1 : 0;
				fdeCount += ele instanceof FrameDescriptionEntry ? 1 : 0;
			}

			String summaryPlateComment = """
					Exception Frame Section%s:

					CIE records: %d
					FDE records: %d
					""".formatted(container.isDwarfDebugFrame() ? " (DWARF)" : "", cieCount,
				fdeCount);
			new SetCommentCmd(memBlock.getStart(), CommentType.PLATE, summaryPlateComment)
					.applyTo(container.getProgram());

		}
		catch (IOException e) {
			Msg.error(this, "Error analyzing GCC exception tables in section " + memBlock.getName(),
				e);

			log.appendMsg("Error analyzing GCC exception tables in section " + memBlock.getName());
			log.appendException(e);

		}

		return regions;
	}

	public static void labelAddress(String baseName, Program program, Address address) {
		try {
			SymbolTable symTable = program.getSymbolTable();
			String name = baseName + "_" + address.toString();
			Symbol sym = symTable.getPrimarySymbol(address);
			if (sym == null) {
				sym = symTable.createLabel(address, name, SourceType.ANALYSIS);
			}
			else {
				sym.setName(name, SourceType.ANALYSIS);
			}
		}
		catch (Exception e) {
			Msg.info(FrameSectionAnalyzer.class, "Unable to label record -- " + e.getMessage());
		}

	}

}
