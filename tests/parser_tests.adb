--  Parser tests. Run with `alr test`, or `alr build` then bin/parser_tests.
--  Every runtime check and contract is on, so a failed range check, index
--  check or postcondition raises an exception, which these tests report as
--  a failure.

with Ada.Command_Line;
with Ada.Exceptions;  use Ada.Exceptions;
with Ada.Numerics.Discrete_Random;
with Ada.Text_IO;     use Ada.Text_IO;
with Ubiquiti;        use Ubiquiti;
with Ubiquiti.Sample; use Ubiquiti.Sample;

procedure Parser_Tests is

   use type Address_Vectors.Vector;

   Checks   : Natural := 0;
   Failures : Natural := 0;

   procedure Check (Condition : Boolean; Label : String) is
   begin
      Checks := Checks + 1;
      if not Condition then
         Failures := Failures + 1;
         Put_Line (Standard_Error, "FAIL: " & Label);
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

   function List (A : IP_MAC_Address) return Address_Vectors.Vector
   is (Address_Vectors.To_Vector (A, 1));

   --  A v2 packet whose header length matches the fields given.
   function V2_Packet (Fields : Byte_Array) return Byte_Array
   is (Byte_Array'[2, 6, Byte (Fields'Length / 256), Byte (Fields'Length mod 256)]
       & Fields);

   --  The exception Parse raises for Data, or Null_Id if it succeeds. Any
   --  exception counts, so a failed runtime check shows up as a wrong result.
   function Error_Of (Data : Byte_Array) return Exception_Id is
   begin
      declare
         Unused : constant Packet := Parse (Data);
      begin
         return Null_Id;
      end;
   exception
      when E : others =>
         return Exception_Identity (E);
   end Error_Of;

   function Name_Of (Id : Exception_Id) return String
   is (if Id = Null_Id then "no error" else Exception_Name (Id));

   procedure Expect_Error (Data : Byte_Array; Want : Exception_Id; Label : String) is
      Got : constant Exception_Id := Error_Of (Data);
   begin
      Check (Got = Want, Label & ": got " & Name_Of (Got) & ", want " & Name_Of (Want));
   end Expect_Error;

   --  Parses input that may be malformed. Only the parser's own exceptions
   --  are allowed; anything else (such as a failed index check or contract)
   --  is a bug.
   procedure Expect_No_Crash (Data : Byte_Array; Label : String) is
      Got : constant Exception_Id := Error_Of (Data);
   begin
      Check (Got = Null_Id
             or else Got = Too_Short'Identity
             or else Got = Length_Past_Buffer'Identity
             or else Got = Empty_V1'Identity
             or else Got = Truncated_Field_Header'Identity
             or else Got = Truncated_Field'Identity
             or else Got = Short_IP_Info'Identity
             or else Got = Unsupported'Identity,
             Label & ": raised " & Name_Of (Got));
   end Expect_No_Crash;

   procedure Test_Sample_Packet is
      Result : constant Packet := Parse (Sample_Packet);
   begin
      Check (Sample_Packet'Length = 159, "sample: length");
      Check (Result.Proto = V2, "sample: protocol");
      Check (Result.Head = (Version => 2, Cmd => 6, Length => 155), "sample: header");
      Check (Result.Addresses = List (Addr (16#F0#, 20)), "sample: addresses");
      Check (Image (Result.Addresses.First_Element) = "192.168.1.20 -> FC:EC:DA:19:63:F0",
             "sample: image");
   end Test_Sample_Packet;

   procedure Test_Image_Limits is
      Widest : constant IP_MAC_Address :=
        (IP => [255, 255, 255, 255], MAC => [others => 16#AB#]);
      Narrow : constant IP_MAC_Address :=
        (IP => [0, 0, 0, 0], MAC => [others => 0]);
      Mixed  : constant IP_MAC_Address :=
        (IP => [10, 0, 255, 9], MAC => [0, 1, 2, 3, 16#0A#, 16#0F#]);
   begin
      Check (Image (Widest) = "255.255.255.255 -> AB:AB:AB:AB:AB:AB", "image: widest");
      Check (Image (Narrow) = "0.0.0.0 -> 00:00:00:00:00:00", "image: narrowest");
      Check (Image (Mixed) = "10.0.255.9 -> 00:01:02:03:0A:0F", "image: mixed");
   end Test_Image_Limits;

   procedure Test_Malformed is
   begin
      Expect_Error (No_Bytes, Too_Short'Identity, "empty input");
      Expect_Error ([2, 6, 0], Too_Short'Identity, "three bytes");
      Expect_Error (Byte_Array'[2, 6, 0, 20] & Info (16#F0#, 20),
                    Length_Past_Buffer'Identity, "length past buffer");
      Expect_Error ([2, 6, 0, 7, IP_Info, 0, 10, 1, 2, 3, 4],
                    Truncated_Field'Identity, "truncated field");
      Expect_Error ([2, 6, 0, 2, IP_Info, 0],
                    Truncated_Field_Header'Identity, "partial field header");
      Expect_Error ([2, 6, 0, 7, IP_Info, 0, 4, 192, 168, 1, 20],
                    Short_IP_Info'Identity, "short ipinfo");
   end Test_Malformed;

   procedure Test_Error_Message is
   begin
      declare
         Unused : constant Packet := Parse ([2, 6, 0, 20]);
      begin
         Check (False, "message: parsed without error");
      end;
   exception
      when E : Length_Past_Buffer =>
         Check (Exception_Message (E) = "header says 20 bytes, 0 available",
                "message: got """ & Exception_Message (E) & """");
   end Test_Error_Message;

   procedure Test_Ignores_Bytes_After_Packet is
   begin
      Check (Parse (V2_Packet (Info (16#F0#, 20)) & Info (16#F1#, 21)).Addresses
               = List (Addr (16#F0#, 20)),
             "ignores bytes after packet");
   end Test_Ignores_Bytes_After_Packet;

   procedure Test_Duplicates_And_Order is
      Three : Address_Vectors.Vector;
   begin
      Check (Parse (V2_Packet (Info (16#F0#, 20) & Info (16#F0#, 20))).Addresses
               = List (Addr (16#F0#, 20)),
             "skips duplicates");

      --  Same MAC with two IPs, and a different MAC: three distinct pairs.
      Three.Append (Addr (16#F0#, 20));
      Three.Append (Addr (16#F0#, 21));
      Three.Append (Addr (16#F1#, 20));
      Check (Parse (V2_Packet (Info (16#F0#, 20) & Info (16#F0#, 21)
                               & Info (16#F1#, 20))).Addresses = Three,
             "keeps distinct pairs in order");
   end Test_Duplicates_And_Order;

   procedure Test_Skips_Unknown_Fields is
   begin
      Check (Parse (V2_Packet (Byte_Array'[Hostname, 0, 4, 85, 66, 78, 84]
                               & Byte_Array'[16#24#, 0, 2, 16#AA#, 16#BB#]
                               & Info (16#F0#, 20))).Addresses
               = List (Addr (16#F0#, 20)),
             "skips unknown fields");
   end Test_Skips_Unknown_Fields;

   --  No fixed limit: 300 distinct pairs, each sent twice.
   procedure Test_Many_Addresses is
      function Many (N : Natural) return Byte_Array is
        (if N = 0 then No_Bytes
         else Many (N - 1) & Info (Byte ((N - 1) / 200), Byte ((N - 1) mod 200))
              & Info (Byte ((N - 1) / 200), Byte ((N - 1) mod 200)));

      Result : constant Packet := Parse (V2_Packet (Many (300)));
   begin
      Check (Natural (Result.Addresses.Length) = 300, "many: count");
      Check (Result.Addresses.Last_Element = Addr (1, 99), "many: last in order");
   end Test_Many_Addresses;

   procedure Test_Versions is
      Result : constant Packet := Parse ([1, 0, 0, 1, 0]);
   begin
      Check (Result.Proto = V1 and then Result.Addresses.Is_Empty, "v1");
      Expect_Error ([1, 0, 0, 0], Empty_V1'Identity, "empty v1");
      Expect_Error ([1, 5, 0, 0], Unsupported'Identity, "v1 with cmd 5");
      Expect_Error ([3, 0, 0, 0], Unsupported'Identity, "version 3");
   end Test_Versions;

   --  Arrays that don't start at index 0 must work too.
   procedure Test_Shifted_Index is
      Shifted : constant Byte_Array (1000 .. 1000 + Sample_Packet'Length - 1) :=
        Sample_Packet;
   begin
      Check (Parse (Shifted).Addresses = List (Addr (16#F0#, 20)), "array starting at 1000");
   end Test_Shifted_Index;

   procedure Test_Every_Truncation is
      All_Fail : Boolean := True;
   begin
      for N in 0 .. Sample_Packet'Length - 1 loop
         if Error_Of (Sample_Packet (Sample_Packet'First .. Sample_Packet'First + N - 1))
              = Null_Id
         then
            All_Fail := False;
            Put_Line (Standard_Error, "prefix of" & N'Image & " bytes parsed");
         end if;
      end loop;
      Check (All_Fail, "every truncation fails");
   end Test_Every_Truncation;

   procedure Test_Single_Byte_Corruption is
      Corrupt : Byte_Array := Sample_Packet;
   begin
      for I in Sample_Packet'Range loop
         for Value of Byte_Array'[16#00#, 16#01#, 16#02#, 16#7F#, 16#FF#] loop
            Corrupt := Sample_Packet;
            Corrupt (I) := Value;
            Expect_No_Crash (Corrupt, "corrupt byte" & I'Image);
         end loop;
      end loop;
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
            Expect_No_Crash (Buffer (0 .. N - 1), "random round" & Round'Image);
         end;
      end loop;

      for Round in 1 .. 20_000 loop
         Corrupt := Sample_Packet;
         for Hit in 1 .. 1 + Round mod 4 loop
            Corrupt (Random_Index.Random (Indexes)) := Random_Bytes.Random (Bytes);
         end loop;
         Expect_No_Crash (Corrupt, "mutation round" & Round'Image);
      end loop;
   end Test_Random_Input;

begin
   Test_Sample_Packet;
   Test_Image_Limits;
   Test_Malformed;
   Test_Error_Message;
   Test_Ignores_Bytes_After_Packet;
   Test_Duplicates_And_Order;
   Test_Skips_Unknown_Fields;
   Test_Many_Addresses;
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
