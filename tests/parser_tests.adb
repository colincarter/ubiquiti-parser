--  Parser tests. Run with `alr test`, or `alr build` then bin/parser_tests.
--  Every runtime check and contract is on, so a failed range check, index
--  check or postcondition raises an exception and fails the run.

with Ada.Command_Line;
with Ada.Numerics.Discrete_Random;
with Ada.Text_IO;      use Ada.Text_IO;
with Ubiquiti;         use Ubiquiti;
with Ubiquiti.Sample;  use Ubiquiti.Sample;

procedure Parser_Tests is

   Checks   : Natural := 0;
   Failures : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      Checks := Checks + 1;
      if not Condition then
         Failures := Failures + 1;
         Put_Line (Standard_Error, "FAIL: " & Name);
      end if;
   end Check;

   No_Bytes : constant Byte_Array (1 .. 0) := [others => 0];

   --  An IPINFO field for MAC FC:EC:DA:19:63:<MAC_Last>, IP 192.168.1.<IP_Last>.
   function Info (MAC_Last, IP_Last : Byte) return Byte_Array
   is ([IP_Info, 0, 10, 16#FC#, 16#EC#, 16#DA#, 16#19#, 16#63#, MAC_Last,
        192, 168, 1, IP_Last]);

   function Addr (MAC_Last, IP_Last : Byte) return IP_MAC_Address
   is (IP  => [192, 168, 1, IP_Last],
       MAC => [16#FC#, 16#EC#, 16#DA#, 16#19#, 16#63#, MAC_Last]);

   --  A v2 packet whose header length matches the fields given.
   function V2_Packet (Fields : Byte_Array) return Byte_Array
   is (Byte_Array'[2, 6, Byte (Fields'Length / 256), Byte (Fields'Length mod 256)]
       & Fields);

   function Status_Of (Data : Byte_Array) return Status is
      Result : Packet;
      Error  : Status;
   begin
      Parse (Data, Result, Error);
      return Error;
   end Status_Of;

   procedure Expect_Status (Data : Byte_Array; Want : Status; Name : String) is
      Got : constant Status := Status_Of (Data);
   begin
      Check (Got = Want,
             Name & ": got " & Status'Image (Got) & ", want " & Status'Image (Want));
   end Expect_Status;

   procedure Test_Sample_Packet is
      Result : Packet;
      Error  : Status;
   begin
      Parse (Sample_Packet, Result, Error);
      Check (Error = OK, "sample: parses");
      Check (Result.Proto = V2, "sample: protocol");
      Check (Result.Head = (Version => 2, Cmd => 6, Length => 155), "sample: header");
      Check (Result.Count = 1, "sample: one address");
      Check (Result.Addresses (1) = Addr (16#F0#, 20), "sample: address");
      Check (Image (Result.Addresses (1)) = "192.168.1.20 -> FC:EC:DA:19:63:F0",
             "sample: image");
   end Test_Sample_Packet;

   procedure Test_Image_Limits is
      Widest : constant IP_MAC_Address :=
        (IP => [255, 255, 255, 255], MAC => [others => 16#AB#]);
      Narrow : constant IP_MAC_Address :=
        (IP => [0, 0, 0, 0], MAC => [others => 0]);
   begin
      Check (Image (Widest) = "255.255.255.255 -> AB:AB:AB:AB:AB:AB", "image: widest");
      Check (Image (Narrow) = "0.0.0.0 -> 00:00:00:00:00:00", "image: narrowest");
   end Test_Image_Limits;

   procedure Test_Malformed is
   begin
      Expect_Status (No_Bytes, Too_Short, "empty input");
      Expect_Status ([2, 6, 0], Too_Short, "three bytes");
      Expect_Status (Byte_Array'[2, 6, 0, 20] & Info (16#F0#, 20),
                     Length_Past_Buffer, "length past buffer");
      Expect_Status ([2, 6, 0, 7, IP_Info, 0, 10, 1, 2, 3, 4],
                     Truncated_Field, "truncated field");
      Expect_Status ([2, 6, 0, 2, IP_Info, 0],
                     Truncated_Field_Header, "partial field header");
      Expect_Status ([2, 6, 0, 7, IP_Info, 0, 4, 192, 168, 1, 20],
                     Short_IP_Info, "short ipinfo");
   end Test_Malformed;

   procedure Test_Error_Leaves_Result_Empty is
      Result : Packet;
      Error  : Status;
   begin
      --  Two good addresses, then a truncated field.
      Parse (V2_Packet (Info (16#F0#, 20) & Info (16#F1#, 21) & [IP_Info, 0, 10, 1]),
             Result, Error);
      Check (Error = Truncated_Field, "error: status");
      Check (Result = Empty_Packet, "error: result is empty");
   end Test_Error_Leaves_Result_Empty;

   procedure Test_Ignores_Bytes_After_Packet is
      Result : Packet;
      Error  : Status;
   begin
      Parse (V2_Packet (Info (16#F0#, 20)) & Info (16#F1#, 21), Result, Error);
      Check (Error = OK and then Result.Count = 1
             and then Result.Addresses (1) = Addr (16#F0#, 20),
             "ignores bytes after packet");
   end Test_Ignores_Bytes_After_Packet;

   procedure Test_Duplicates_And_Order is
      Result : Packet;
      Error  : Status;
   begin
      Parse (V2_Packet (Info (16#F0#, 20) & Info (16#F0#, 20)), Result, Error);
      Check (Error = OK and then Result.Count = 1, "skips duplicates");

      --  Same MAC with two IPs, and a different MAC: three distinct pairs.
      Parse (V2_Packet (Info (16#F0#, 20) & Info (16#F0#, 21) & Info (16#F1#, 20)),
             Result, Error);
      Check (Error = OK and then Result.Count = 3
             and then Result.Addresses (1) = Addr (16#F0#, 20)
             and then Result.Addresses (2) = Addr (16#F0#, 21)
             and then Result.Addresses (3) = Addr (16#F1#, 20),
             "keeps distinct pairs in order");
   end Test_Duplicates_And_Order;

   procedure Test_Skips_Unknown_Fields is
      Result : Packet;
      Error  : Status;
   begin
      Parse (V2_Packet (Byte_Array'[Hostname, 0, 4, 85, 66, 78, 84]
                        & Byte_Array'[16#24#, 0, 2, 16#AA#, 16#BB#]
                        & Info (16#F0#, 20)),
             Result, Error);
      Check (Error = OK and then Result.Count = 1, "skips unknown fields");
   end Test_Skips_Unknown_Fields;

   procedure Test_Address_Limit is
      function Many (N : Natural) return Byte_Array is
        (if N = 0 then No_Bytes else Many (N - 1) & Info (16#F0#, Byte (N)));

      Result : Packet;
      Error  : Status;
   begin
      Parse (V2_Packet (Many (Max_Addresses)), Result, Error);
      Check (Error = OK and then Result.Count = Max_Addresses, "exactly the limit");

      Expect_Status (V2_Packet (Many (Max_Addresses + 1)), Too_Many_Addresses,
                     "over the limit");
   end Test_Address_Limit;

   procedure Test_Versions is
      Result : Packet;
      Error  : Status;
   begin
      Expect_Status ([1, 0, 0, 0], Empty_V1, "empty v1");

      Parse ([1, 0, 0, 1, 0], Result, Error);
      Check (Error = OK and then Result.Proto = V1 and then Result.Count = 0, "v1");

      Expect_Status ([1, 5, 0, 0], Unsupported, "v1 with cmd 5");
      Expect_Status ([3, 0, 0, 0], Unsupported, "version 3");
   end Test_Versions;

   --  Arrays that don't start at index 0 must work too.
   procedure Test_Shifted_Index is
      Shifted : constant Byte_Array (1000 .. 1000 + Sample_Packet'Length - 1) :=
        Sample_Packet;
      Result  : Packet;
      Error   : Status;
   begin
      Parse (Shifted, Result, Error);
      Check (Error = OK and then Result.Count = 1, "array starting at 1000");
   end Test_Shifted_Index;

   procedure Test_Every_Truncation is
   begin
      for N in 0 .. Sample_Packet'Length - 1 loop
         if Status_Of (Sample_Packet (Sample_Packet'First .. Sample_Packet'First + N - 1)) = OK
         then
            Check (False, "prefix of" & N'Image & " bytes should fail");
         end if;
      end loop;
      Check (True, "every truncation fails");
   end Test_Every_Truncation;

   procedure Test_Single_Byte_Corruption is
      Corrupt : Byte_Array := Sample_Packet;
      Unused  : Status;
   begin
      for I in Sample_Packet'Range loop
         for Value of Byte_Array'[16#00#, 16#01#, 16#02#, 16#7F#, 16#FF#] loop
            Corrupt := Sample_Packet;
            Corrupt (I) := Value;
            Unused := Status_Of (Corrupt);
         end loop;
      end loop;
      Check (True, "single byte corruption");
   end Test_Single_Byte_Corruption;

   procedure Test_Random_Input is
      package Random_Bytes is new Ada.Numerics.Discrete_Random (Byte);
      subtype Length_Range is Natural range 0 .. 512;
      package Random_Lengths is new Ada.Numerics.Discrete_Random (Length_Range);
      subtype Sample_Index is Natural range Sample_Packet'First .. Sample_Packet'Last;
      package Random_Index is new Ada.Numerics.Discrete_Random (Sample_Index);

      Bytes   : Random_Bytes.Generator;
      Lengths : Random_Lengths.Generator;
      Indexes : Random_Index.Generator;
      Buffer  : Byte_Array (0 .. 511);
      Corrupt : Byte_Array := Sample_Packet;
      Unused  : Status;
   begin
      Random_Bytes.Reset (Bytes, 1);
      Random_Lengths.Reset (Lengths, 2);
      Random_Index.Reset (Indexes, 3);

      for Round in 1 .. 20_000 loop
         declare
            N : constant Length_Range := Random_Lengths.Random (Lengths);
         begin
            for B of Buffer loop
               B := Random_Bytes.Random (Bytes);
            end loop;
            --  Half the time give it a plausible v2 header so fields get walked.
            if N >= Header_Size and then Round mod 2 = 0 then
               Buffer (0 .. 3) :=
                 [2, 6, Byte ((N - Header_Size) / 256), Byte ((N - Header_Size) mod 256)];
            end if;
            Unused := Status_Of (Buffer (0 .. N - 1));
         end;
      end loop;

      for Round in 1 .. 20_000 loop
         Corrupt := Sample_Packet;
         for Hit in 1 .. 1 + Round mod 4 loop
            Corrupt (Random_Index.Random (Indexes)) := Random_Bytes.Random (Bytes);
         end loop;
         Unused := Status_Of (Corrupt);
      end loop;

      Check (True, "random input");
   end Test_Random_Input;

begin
   Test_Sample_Packet;
   Test_Image_Limits;
   Test_Malformed;
   Test_Error_Leaves_Result_Empty;
   Test_Ignores_Bytes_After_Packet;
   Test_Duplicates_And_Order;
   Test_Skips_Unknown_Fields;
   Test_Address_Limit;
   Test_Versions;
   Test_Shifted_Index;
   Test_Every_Truncation;
   Test_Single_Byte_Corruption;
   Test_Random_Input;

   if Failures > 0 then
      Put_Line (Standard_Error, Failures'Image & " of" & Checks'Image & " checks failed");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   else
      Put_Line ("all" & Checks'Image & " checks passed");
   end if;
end Parser_Tests;
