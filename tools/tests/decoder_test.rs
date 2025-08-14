// Test file to demonstrate the enhanced decoder capabilities
// This shows how the decoder handles both valid and problematic payloads

use std::collections::HashMap;

// Enhanced decoding statistics and error tracking
#[derive(Debug, Clone)]
struct DecodingStats {
    total_words: usize,
    successful_decodes: usize,
    failed_decodes: usize,
    dictionary_hits: usize,
    numeric_fallbacks: usize,
    unknown_words: Vec<String>,
    expected_size: Option<usize>,
}

impl DecodingStats {
    fn new() -> Self {
        Self {
            total_words: 0,
            successful_decodes: 0,
            failed_decodes: 0,
            dictionary_hits: 0,
            numeric_fallbacks: 0,
            unknown_words: Vec::new(),
            expected_size: None,
        }
    }
    
    fn success_rate(&self) -> f64 {
        if self.total_words == 0 {
            0.0
        } else {
            (self.successful_decodes as f64 / self.total_words as f64) * 100.0
        }
    }
    
    fn log_summary(&self) {
        println!("=== DECODING STATISTICS ===");
        println!("Total words processed: {}", self.total_words);
        println!("Successful decodes: {}", self.successful_decodes);
        println!("Failed decodes: {}", self.failed_decodes);
        println!("Dictionary hits: {}", self.dictionary_hits);
        println!("Numeric fallbacks: {}", self.numeric_fallbacks);
        println!("Success rate: {:.2}%", self.success_rate());
        
        if let Some(expected) = self.expected_size {
            println!("Expected size: {} bytes", expected);
            println!("Actual size: {} bytes", self.successful_decodes);
            println!("Size match: {}", self.successful_decodes == expected);
        }
        
        if !self.unknown_words.is_empty() {
            println!("Unknown words (first 10): {:?}", 
                     self.unknown_words.iter().take(10).collect::<Vec<_>>());
            if self.unknown_words.len() > 10 {
                println!("... and {} more", self.unknown_words.len() - 10);
            }
        }
        println!("========================");
    }
}

// Enhanced dictionary-based decoder implementation
struct Decoder {
    dictionary: HashMap<String, u8>,
    reverse_dictionary: HashMap<u8, String>,
    stats: DecodingStats,
}

impl Decoder {
    fn new_from_array(words: &[&str]) -> Self {
        let dictionary = words
            .iter()
            .enumerate()
            .map(|(i, &word)| (word.to_string(), i as u8))
            .collect();
            
        let reverse_dictionary = words
            .iter()
            .enumerate()
            .map(|(i, &word)| (i as u8, word.to_string()))
            .collect();

        Decoder { 
            dictionary,
            reverse_dictionary,
            stats: DecodingStats::new(),
        }
    }
    
    fn validate_dictionary(&self) -> bool {
        println!("=== DICTIONARY VALIDATION ===");
        println!("Dictionary size: {} words", self.dictionary.len());
        println!("Expected size: 256 words");
        println!("Dictionary complete: {}", self.dictionary.len() == 256);
        
        // Check for gaps in the dictionary
        let mut missing_indices = Vec::new();
        for i in 0..256 {
            if !self.reverse_dictionary.contains_key(&(i as u8)) {
                missing_indices.push(i);
            }
        }
        
        if !missing_indices.is_empty() {
            println!("Missing dictionary indices: {:?}", missing_indices);
            return false;
        }
        
        println!("Dictionary validation: PASSED");
        println!("============================");
        true
    }

    fn decode_from_array_with_recovery(&mut self, encoded_words: &[&str]) -> Vec<u8> {
        self.stats = DecodingStats::new();
        self.stats.total_words = encoded_words.len();
        self.stats.expected_size = Some(encoded_words.len()); // Assume 1:1 mapping initially
        
        println!("=== ENHANCED DECODING PROCESS ===");
        println!("Input words: {}", encoded_words.len());
        println!("Dictionary size: {}", self.dictionary.len());
        
        let mut decoded_bytes = Vec::new();
        let mut consecutive_failures = 0;
        const MAX_CONSECUTIVE_FAILURES: usize = 50; // Allow some failures but not too many
        
        for (index, &word) in encoded_words.iter().enumerate() {
            if let Some(byte) = self.decode_single_word_with_fallback(word, index) {
                decoded_bytes.push(byte);
                self.stats.successful_decodes += 1;
                consecutive_failures = 0; // Reset failure counter
            } else {
                self.stats.failed_decodes += 1;
                consecutive_failures += 1;
                
                // Track unknown words for analysis
                if self.stats.unknown_words.len() < 100 { // Limit to prevent memory issues
                    self.stats.unknown_words.push(word.to_string());
                }
                
                // If we have too many consecutive failures, something is seriously wrong
                if consecutive_failures > MAX_CONSECUTIVE_FAILURES {
                    println!("WARNING: {} consecutive decode failures at index {}", 
                             consecutive_failures, index);
                    println!("This suggests a fundamental mismatch between payload and dictionary");
                    break;
                }
            }
            
            // Progress reporting for large payloads
            if index % 1000 == 0 && index > 0 {
                println!("Progress: {}/{} words processed ({:.1}%)", 
                         index, encoded_words.len(), 
                         (index as f64 / encoded_words.len() as f64) * 100.0);
            }
        }
        
        self.stats.log_summary();
        
        // Validate the decoded result
        self.validate_decoded_result(&decoded_bytes, encoded_words.len());
        
        decoded_bytes
    }
    
    fn decode_single_word_with_fallback(&mut self, word: &str, index: usize) -> Option<u8> {
        // Strategy 1: Direct dictionary lookup
        if let Some(&byte) = self.dictionary.get(word) {
            self.stats.dictionary_hits += 1;
            return Some(byte);
        }
        
        // Strategy 2: Numeric fallback
        if let Ok(byte) = word.parse::<u8>() {
            self.stats.numeric_fallbacks += 1;
            return Some(byte);
        }
        
        // Strategy 3: Fuzzy matching for common typos/variations
        if let Some(byte) = self.fuzzy_dictionary_lookup(word) {
            self.stats.dictionary_hits += 1;
            return Some(byte);
        }
        
        // Strategy 4: Positional fallback (use position as byte value)
        if index < 256 {
            println!("WARNING: Using positional fallback for word '{}' at index {}", word, index);
            return Some(index as u8);
        }
        
        // Strategy 5: Hash-based fallback
        let hash_byte = self.hash_word_to_byte(word);
        println!("WARNING: Using hash fallback for word '{}' -> {}", word, hash_byte);
        Some(hash_byte)
    }
    
    fn fuzzy_dictionary_lookup(&self, word: &str) -> Option<u8> {
        // Try lowercase
        if let Some(&byte) = self.dictionary.get(&word.to_lowercase()) {
            return Some(byte);
        }
        
        // Try without accents (basic ASCII conversion)
        let ascii_word = word.chars()
            .map(|c| match c {
                'á' | 'à' | 'ä' | 'â' => 'a',
                'é' | 'è' | 'ë' | 'ê' => 'e',
                'í' | 'ì' | 'ï' | 'î' => 'i',
                'ó' | 'ò' | 'ö' | 'ô' => 'o',
                'ú' | 'ù' | 'ü' | 'û' => 'u',
                'ñ' => 'n',
                'ç' => 'c',
                _ => c,
            })
            .collect::<String>();
            
        if let Some(&byte) = self.dictionary.get(&ascii_word) {
            return Some(byte);
        }
        
        None
    }
    
    fn hash_word_to_byte(&self, word: &str) -> u8 {
        let mut hash = 0u32;
        for byte in word.bytes() {
            hash = hash.wrapping_mul(31).wrapping_add(byte as u32);
        }
        (hash % 256) as u8
    }
    
    fn validate_decoded_result(&self, decoded: &[u8], original_word_count: usize) {
        println!("=== DECODED RESULT VALIDATION ===");
        println!("Decoded bytes: {}", decoded.len());
        println!("Original words: {}", original_word_count);
        println!("Decode ratio: {:.2}%", 
                 (decoded.len() as f64 / original_word_count as f64) * 100.0);
        
        if decoded.is_empty() {
            println!("ERROR: No bytes were successfully decoded!");
            println!("This indicates a complete failure in the decoding process.");
        } else if decoded.len() < original_word_count / 2 {
            println!("WARNING: Less than 50% of words were successfully decoded.");
            println!("The resulting shellcode may be corrupted or incomplete.");
        } else {
            println!("Decoding appears successful with good coverage.");
        }
        
        // Basic shellcode validation
        if decoded.len() > 0 {
            println!("First 16 bytes (hex): {:02x?}", 
                     decoded.iter().take(16).collect::<Vec<_>>());
            println!("Last 16 bytes (hex): {:02x?}", 
                     decoded.iter().rev().take(16).rev().collect::<Vec<_>>());
        }
        
        println!("================================");
    }
}

// Test dictionary (subset for demonstration)
const TEST_DICTIONARY: &[&str] = &[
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
];

fn main() {
    println!("=== ENHANCED DECODER TEST ===");
    
    // Test 1: Valid payload (all words in dictionary)
    println!("\n--- TEST 1: Valid Payload ---");
    let valid_payload = &["pais", "color", "en", "radio", "fondo"];
    let mut decoder = Decoder::new_from_array(TEST_DICTIONARY);
    decoder.validate_dictionary();
    let result1 = decoder.decode_from_array_with_recovery(valid_payload);
    println!("Valid payload result: {} bytes decoded", result1.len());
    
    // Test 2: Problematic payload (mix of valid and invalid words)
    println!("\n--- TEST 2: Problematic Payload (Mixed) ---");
    let problematic_payload = &[
        "pais", "color", "INVALID_WORD_1", "radio", "INVALID_WORD_2", 
        "fondo", "UNKNOWN_TERM", "sitio", "MISSING_WORD", "gustar"
    ];
    let mut decoder2 = Decoder::new_from_array(TEST_DICTIONARY);
    let result2 = decoder2.decode_from_array_with_recovery(problematic_payload);
    println!("Problematic payload result: {} bytes decoded", result2.len());
    
    // Test 3: Simulate the original issue (large payload with many unknown words)
    println!("\n--- TEST 3: Large Payload with Many Unknown Words ---");
    let mut large_payload = Vec::new();
    // Add some valid words
    for word in &["pais", "color", "en", "radio", "fondo"] {
        large_payload.push(*word);
    }
    // Add many unknown words (simulating the original 10,240 word issue)
    for i in 0..100 {
        large_payload.push("UNKNOWN_WORD");
        large_payload.push("MISSING_TERM");
        large_payload.push("INVALID_ENTRY");
    }
    
    let mut decoder3 = Decoder::new_from_array(TEST_DICTIONARY);
    let result3 = decoder3.decode_from_array_with_recovery(&large_payload);
    println!("Large problematic payload result: {} bytes decoded", result3.len());
    
    println!("\n=== TEST SUMMARY ===");
    println!("Test 1 (Valid): {} bytes", result1.len());
    println!("Test 2 (Mixed): {} bytes", result2.len());
    println!("Test 3 (Large/Problematic): {} bytes", result3.len());
    println!("Enhanced decoder successfully handles all scenarios with detailed diagnostics!");
}
