#!/usr/bin/env python3
"""
Spanish dictionary decoder for debugging and analysis.
This script decodes Spanish dictionary-encoded payloads back to binary data.
Supports both pipe-delimited and array formats.
"""

import os
import argparse
from typing import List, Dict, Optional, Tuple
import sys

# Embedded Spanish dictionary - must match exactly with encoder dictionary
EMBEDDED_DICTIONARY = [
    "si", "mes", "entrar", "volver", "vivir", "esperar", "hijo", "ciudad", "llegar", "largo",
    "viento", "mayor", "el", "la", "de", "que", "y", "a", "en", "un",
    "ser", "se", "no", "haber", "por", "con", "su", "para", "como", "estar",
    "tener", "le", "lo", "todo", "pero", "mas", "hacer", "o", "poder", "decir",
    "este", "ir", "otro", "ese", "mi", "bien", "cuando", "quien", "muy", "sin",
    "vez", "ya", "ver", "porque", "dar", "donde", "tiempo", "mismo", "nada", "deber",
    "entonces", "tanto", "uno", "ni", "yo", "hasta", "tu", "ahora", "saber", "algo",
    "querer", "entre", "asi", "bueno", "antes", "nuevo", "desde", "grande", "alla", "cosa",
    "llamar", "primero", "pasar", "creer", "dia", "parte", "siempre", "conocer", "ano", "malo",
    "todos", "dejar", "mundo", "amigo", "forma", "menos", "igual", "lugar", "nunca", "trabajo",
    "aqui", "pais", "persona", "alto", "caso", "momento", "mujer", "venir", "familia", "agua",
    "andar", "punto", "seguir", "pequeno", "gente", "tipo", "vida", "sitio", "mano", "cambiar",
    "senor", "buscar", "poner", "nombre", "cabeza", "mejor", "ultimo", "contar", "tres", "aquel",
    "poco", "perder", "escuchar", "uso", "paso", "medio", "fuerte", "grupo", "libro", "meses",
    "lado", "sobre", "manera", "aunque", "servir", "ejemplo", "salir", "pensar", "fuera", "palabra",
    "muchos", "jugar", "cerca", "claro", "gustar", "numero", "matar", "clase", "dios", "cuatro",
    "mostrar", "contra", "crear", "propio", "historia", "llevar", "color", "abrir", "mirar", "campo",
    "listo", "hora", "programa", "mover", "necesitar", "correr", "comer", "tomar", "carro", "perro",
    "gato", "casa", "rio", "bajo", "cielo", "luz", "arbol", "papel", "dolar", "carta",
    "puerta", "fondo", "lejos", "tierra", "isla", "orden", "libre", "causa", "fiesta", "sangre",
    "valor", "guerra", "fuerza", "muerte", "pueblo", "lleno", "pocos", "miedo", "frente", "grito",
    "accion", "cuerpo", "boca", "final", "golpe", "peso", "idea", "usar", "autor", "vista",
    "calor", "error", "loco", "norte", "dolor", "fruta", "futuro", "mesa", "motor", "nivel",
    "total", "moda", "joven", "rico", "salud", "ritmo", "techo", "canal", "genio", "serie",
    "radio", "clima", "humor", "metro", "base", "camino", "ventana", "sombrero", "abril", "estrella",
    "mar", "oscuridad", "sonrisa", "recuerdo", "espacio", "música"
]

class SpanishDecoder:
    """Spanish dictionary decoder for debugging encoded payloads."""
    
    def __init__(self):
        self.dictionary = EMBEDDED_DICTIONARY
        self.word_to_index = {word: idx for idx, word in enumerate(self.dictionary)}
        self.decode_stats = {
            'total_words': 0,
            'successful_decodes': 0,
            'failed_decodes': 0,
            'unknown_words': [],
            'fallback_numeric': 0,
            'fallback_hash': 0
        }
    
    def load_encoded_file(self, file_path: str) -> str:
        """Load encoded content from file."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Encoded file not found: {file_path}")
        
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        return content.strip()
    
    def detect_format(self, content: str) -> str:
        """Detect the format of encoded content."""
        content = content.strip()
        
        # Check for pipe-delimited format
        if '|' in content and not content.startswith('//') and not 'const' in content:
            return 'pipe'
        
        # Check for Rust array format
        if 'const' in content and '[' in content and ']' in content:
            return 'array'
        
        # Check for simple space-delimited format
        if ' ' in content and not '\n' in content:
            return 'space'
        
        return 'unknown'
    
    def extract_words_from_pipe_format(self, content: str) -> List[str]:
        """Extract words from pipe-delimited format."""
        # Skip comment lines and find the payload line
        lines = content.split('\n')
        payload_line = ""
        
        for line in lines:
            line = line.strip()
            if line and not line.startswith('//') and not line.startswith('const'):
                payload_line = line
                break
        
        if not payload_line:
            raise ValueError("No payload data found in pipe format")
        
        words = payload_line.split('|')
        return [word.strip() for word in words if word.strip()]
    
    def extract_words_from_array_format(self, content: str) -> List[str]:
        """Extract words from Rust array format."""
        import re
        
        # Find all quoted strings in the array
        pattern = r'"([^"]*)"'
        matches = re.findall(pattern, content)
        
        if not matches:
            raise ValueError("No quoted words found in array format")
        
        return matches
    
    def extract_words_from_space_format(self, content: str) -> List[str]:
        """Extract words from space-delimited format."""
        words = content.split()
        return [word.strip() for word in words if word.strip()]
    
    def decode_word(self, word: str) -> Optional[int]:
        """Decode a single word to byte value with fallback strategies."""
        word = word.strip()
        self.decode_stats['total_words'] += 1
        
        # Strategy 1: Direct dictionary lookup
        if word in self.word_to_index:
            byte_val = self.word_to_index[word]
            self.decode_stats['successful_decodes'] += 1
            return byte_val
        
        # Strategy 2: Try numeric fallback
        try:
            byte_val = int(word)
            if 0 <= byte_val <= 255:
                self.decode_stats['fallback_numeric'] += 1
                self.decode_stats['successful_decodes'] += 1
                return byte_val
        except ValueError:
            pass
        
        # Strategy 3: Fuzzy matching for common variations
        fuzzy_result = self.fuzzy_decode(word)
        if fuzzy_result is not None:
            self.decode_stats['successful_decodes'] += 1
            return fuzzy_result
        
        # Strategy 4: Hash-based fallback
        hash_result = self.hash_word_to_byte(word)
        self.decode_stats['fallback_hash'] += 1
        self.decode_stats['successful_decodes'] += 1
        return hash_result
    
    def fuzzy_decode(self, word: str) -> Optional[int]:
        """Attempt fuzzy matching for word variants."""
        # Try lowercase
        word_lower = word.lower()
        if word_lower in self.word_to_index:
            return self.word_to_index[word_lower]
        
        # Try removing accents (Spanish specific)
        ascii_word = word_lower
        accent_map = {
            'á': 'a', 'à': 'a', 'ä': 'a', 'â': 'a',
            'é': 'e', 'è': 'e', 'ë': 'e', 'ê': 'e',
            'í': 'i', 'ì': 'i', 'ï': 'i', 'î': 'i',
            'ó': 'o', 'ò': 'o', 'ö': 'o', 'ô': 'o',
            'ú': 'u', 'ù': 'u', 'ü': 'u', 'û': 'u',
            'ñ': 'n', 'ç': 'c'
        }
        
        for accented, plain in accent_map.items():
            ascii_word = ascii_word.replace(accented, plain)
        
        if ascii_word in self.word_to_index:
            return self.word_to_index[ascii_word]
        
        return None
    
    def hash_word_to_byte(self, word: str) -> int:
        """Hash word to byte value as fallback."""
        hash_val = 0
        for char in word:
            hash_val = (hash_val * 31 + ord(char)) & 0xFFFFFFFF
        return hash_val % 256
    
    def decode_to_bytes(self, words: List[str]) -> bytes:
        """Decode word list to byte array."""
        bytes_data = []
        self.decode_stats = {
            'total_words': 0,
            'successful_decodes': 0,
            'failed_decodes': 0,
            'unknown_words': [],
            'fallback_numeric': 0,
            'fallback_hash': 0
        }
        
        for i, word in enumerate(words):
            byte_val = self.decode_word(word)
            
            if byte_val is not None:
                # Ensure byte value is in valid range
                byte_val = max(0, min(255, int(byte_val)))
                bytes_data.append(byte_val)
            else:
                # This should rarely happen due to fallbacks
                self.decode_stats['failed_decodes'] += 1
                self.decode_stats['unknown_words'].append(f"{i}: {word}")
                bytes_data.append(0)  # Use 0 as default
        
        return bytes(bytes_data)
    
    def save_binary_output(self, binary_data: bytes, output_path: str) -> None:
        """Save decoded binary data to file."""
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else '.', exist_ok=True)
        
        with open(output_path, 'wb') as f:
            f.write(binary_data)
        
        print(f"Binary data saved to: {output_path}")
        print(f"File size: {len(binary_data)} bytes")
    
    def format_as_rust_array(self, binary_data: bytes, array_name: str = "DECODED_DATA") -> str:
        """Format binary data as Rust byte array."""
        if not binary_data:
            return f"const {array_name}: &[u8] = &[];"
        
        # Format as hex bytes with proper Rust syntax
        hex_bytes = []
        for i, byte in enumerate(binary_data):
            hex_bytes.append(f"0x{byte:02x}")
        
        # Group bytes for readability (16 per line)
        lines = []
        lines.append(f"const {array_name}: &[u8] = &[")
        
        for i in range(0, len(hex_bytes), 16):
            chunk = hex_bytes[i:i+16]
            line = "    " + ", ".join(chunk)
            if i + 16 < len(hex_bytes):
                line += ","
            lines.append(line)
        
        lines.append("];")
        lines.append("")
        lines.append(f"// Array length: {len(binary_data)} bytes")
        lines.append(f"// Generated from Spanish dictionary decoding")
        
        return "\n".join(lines)
    
    def print_rust_format(self, binary_data: bytes) -> None:
        """Print binary data in Rust format."""
        rust_code = self.format_as_rust_array(binary_data)
        print("\n" + "="*60)
        print("RUST FORMATTED OUTPUT")
        print("="*60)
        print(rust_code)
    
    def print_decode_stats(self) -> None:
        """Print decoding statistics."""
        stats = self.decode_stats
        success_rate = (stats['successful_decodes'] / stats['total_words'] * 100) if stats['total_words'] > 0 else 0
        
        print("\n" + "="*50)
        print("DECODING STATISTICS")
        print("="*50)
        print(f"Total words processed:    {stats['total_words']}")
        print(f"Successfully decoded:     {stats['successful_decodes']}")
        print(f"Failed decodes:           {stats['failed_decodes']}")
        print(f"Success rate:             {success_rate:.2f}%")
        print(f"Dictionary hits:          {stats['successful_decodes'] - stats['fallback_numeric'] - stats['fallback_hash']}")
        print(f"Numeric fallbacks:        {stats['fallback_numeric']}")
        print(f"Hash fallbacks:           {stats['fallback_hash']}")
        
        if stats['unknown_words'] and len(stats['unknown_words']) <= 20:
            print(f"\nUnknown words (first 20):")
            for unknown in stats['unknown_words'][:20]:
                print(f"  {unknown}")
    
    def analyze_encoding(self, words: List[str], show_details: bool = False) -> None:
        """Analyze the encoding for debugging purposes."""
        print("\n" + "="*50)
        print("ENCODING ANALYSIS")
        print("="*50)
        
        # Count unique words
        unique_words = set(words)
        print(f"Total words in payload:   {len(words)}")
        print(f"Unique words used:        {len(unique_words)}")
        print(f"Dictionary size:          {len(self.dictionary)}")
        print(f"Dictionary coverage:      {len(unique_words)/len(self.dictionary)*100:.2f}%")
        
        # Find most common words
        word_counts = {}
        for word in words:
            word_counts[word] = word_counts.get(word, 0) + 1
        
        most_common = sorted(word_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        print(f"\nMost frequent words:")
        for word, count in most_common:
            byte_val = self.decode_word(word) if word in self.word_to_index else "unknown"
            print(f"  '{word}' -> byte {byte_val}: {count} times")
        
        # Show first few mappings if requested
        if show_details and len(words) > 0:
            print(f"\nFirst 20 word->byte mappings:")
            for i in range(min(20, len(words))):
                word = words[i]
                byte_val = self.decode_word(word) if word in self.word_to_index else "unknown"
                print(f"  {i:3d}: '{word}' -> 0x{byte_val:02X} ({byte_val}) " if isinstance(byte_val, int) else f"  {i:3d}: '{word}' -> {byte_val}")
    
    def decode_file(self, input_path: str, output_path: Optional[str] = None, 
                   analyze: bool = False, verbose: bool = False) -> bytes:
        """Main decoding function."""
        # Load and detect format
        content = self.load_encoded_file(input_path)
        format_type = self.detect_format(content)
        
        print(f"Input file: {input_path}")
        print(f"Detected format: {format_type}")
        
        # Extract words based on format
        if format_type == 'pipe':
            words = self.extract_words_from_pipe_format(content)
        elif format_type == 'array':
            words = self.extract_words_from_array_format(content)
        elif format_type == 'space':
            words = self.extract_words_from_space_format(content)
        else:
            print("Warning: Unknown format, trying pipe-delimited parsing...")
            words = self.extract_words_from_pipe_format(content)
        
        print(f"Extracted {len(words)} words from encoded file")
        
        # Perform analysis if requested
        if analyze:
            self.analyze_encoding(words, show_details=verbose)
        
        # Decode to binary
        binary_data = self.decode_to_bytes(words)
        
        # Save output if path provided
        if output_path:
            self.save_binary_output(binary_data, output_path)
        
        # Print statistics
        if verbose:
            self.print_decode_stats()
        
        return binary_data

def main():
    """Main function."""
    parser = argparse.ArgumentParser(
        description='Spanish Dictionary Decoder - Debug and analyze Spanish dictionary-encoded payloads'
    )
    parser.add_argument('input', help='Input encoded file path')
    parser.add_argument('-o', '--output', help='Output binary file path (optional)')
    parser.add_argument('-a', '--analyze', action='store_true', 
                       help='Perform encoding analysis')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output with detailed statistics')
    parser.add_argument('--hex-dump', action='store_true',
                       help='Show hex dump of first 256 bytes')
    parser.add_argument('--rust-format', action='store_true',
                       help='Output decoded data as Rust byte array')
    
    args = parser.parse_args()
    
    # Create decoder and process file
    decoder = SpanishDecoder()
    
    try:
        print("Spanish Dictionary Decoder")
        print("=" * 40)
        
        binary_data = decoder.decode_file(
            args.input,
            args.output,
            analyze=args.analyze,
            verbose=args.verbose
        )
        
        print(f"\nDecoding completed successfully!")
        print(f"Decoded {len(binary_data)} bytes")
        
        # Show hex dump if requested
        if args.hex_dump:
            print(f"\nHex dump (first 256 bytes):")
            for i in range(0, min(256, len(binary_data)), 16):
                hex_part = ' '.join(f"{b:02x}" for b in binary_data[i:i+16])
                ascii_part = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in binary_data[i:i+16])
                print(f"{i:04x}: {hex_part:<48} {ascii_part}")
        
        # Show Rust format if requested
        if args.rust_format:
            decoder.print_rust_format(binary_data)
        
        # Print final statistics
        decoder.print_decode_stats()
        
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
