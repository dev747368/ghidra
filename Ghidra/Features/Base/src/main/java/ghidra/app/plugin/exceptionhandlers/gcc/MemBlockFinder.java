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
package ghidra.app.plugin.exceptionhandlers.gcc;

import java.util.*;

import ghidra.app.util.opinion.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

public class MemBlockFinder {

	private static final Map<String, String> PREFIXES_BY_LOADER = Map.of( // loader name -> prefix
		ElfLoader.ELF_NAME, ".", // Elf
		PeLoader.PE_NAME, ".",  // windows .exe
		CoffLoader.COFF_NAME, ".", // objs
		MachoLoader.MACH_O_NAME, "__" // Mac Macho, section names are limited to 16 chars, should truncate requested name if longer when searching
	);

	public static String getBlockName(Program program, String name) {
		return PREFIXES_BY_LOADER.getOrDefault(
			Objects.requireNonNullElse(program.getExecutableFormat(), ""), "") + name;
	}

	public static MemoryBlock getBlock(Program program, String name) {
		return program.getMemory().getBlock(getBlockName(program, name));
	}

	public static boolean hasBlock(Program program, String name) {
		return getBlock(program, name) != null;
	}

	public static List<MemoryBlock> getBlocksWithPrefix(Program program, String prefix) {
		List<MemoryBlock> results = new ArrayList<>();
		String searchPrefix = getBlockName(program, prefix);
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.getName().startsWith(searchPrefix)) {
				results.add(block);
			}
		}
		return results;
	}

	public static boolean hasBlockWithPrefix(Program program, String prefix) {
		String searchPrefix = getBlockName(program, prefix);
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.getName().startsWith(searchPrefix)) {
				return true;
			}
		}
		return false;
	}

}
